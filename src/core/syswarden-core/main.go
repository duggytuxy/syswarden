package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"syswarden-core/config"
	"syswarden-core/engine"
	"syswarden-core/firewall"
	"syswarden-core/internal/runtimepaths"
	"syswarden-core/journal"
	"syswarden-core/logger"
	"syswarden-core/network"
	"syswarden-core/security"
	"syswarden-core/telemetry"

	"golang.org/x/sys/unix"

	"github.com/spf13/viper"
)

const (
	coreRemovalTombstonePath   = "/var/lib/syswarden/removal-in-progress-v1"
	coreRemovalFinalizingPath  = "/var/lib/.syswarden-removal-finalizing-v1"
	coreRemovalTombstoneRecord = "SYSWARDEN_REMOVAL_V1\nstate=in-progress\n"
)

// The package finalizer atomically renames the original marker to its external
// location before removing the state directory. Read the source first so a
// concurrent rename cannot make both observations report an absent marker.
func inspectCoreStartupRemoval(inspect func(string, uint32, uint32) (bool, error)) (bool, error) {
	present, err := inspect(coreRemovalTombstonePath, 0, 0)
	if err != nil || present {
		return true, err
	}
	return inspect(coreRemovalFinalizingPath, 0, 0)
}

func inspectCoreRemovalTombstone(path string, expectedUID, expectedGID uint32) (bool, error) {
	name := filepath.Base(path)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || (name != "removal-in-progress-v1" && name != ".syswarden-removal-finalizing-v1") {
		return true, fmt.Errorf("removal tombstone path is not fixed, clean, and absolute")
	}
	parentPath := filepath.Dir(path)
	parent, err := os.Lstat(parentPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("inspect removal state directory: %w", err)
	}
	parentStat, parentOK := parent.Sys().(*syscall.Stat_t)
	if !parentOK || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 ||
		parentStat.Uid != expectedUID || parentStat.Gid != expectedGID {
		return true, fmt.Errorf("refusing unsafe or modified removal tombstone")
	}
	parentFD, err := unix.Open(parentPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0) // #nosec G304 -- fixed production path or isolated test fixture
	if err != nil {
		return true, fmt.Errorf("pin removal state directory: %w", err)
	}
	parentFile := os.NewFile(uintptr(parentFD), parentPath)
	if parentFile == nil {
		_ = unix.Close(parentFD)
		return true, fmt.Errorf("pin removal state directory")
	}
	defer parentFile.Close()
	openedParent, parentStatErr := parentFile.Stat()
	afterParent, afterParentErr := os.Lstat(parentPath)
	if parentStatErr != nil || afterParentErr != nil || !os.SameFile(parent, openedParent) || !os.SameFile(openedParent, afterParent) {
		return true, errors.Join(fmt.Errorf("removal state directory changed while pinning"), parentStatErr, afterParentErr)
	}
	fileFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("open removal tombstone without following links: %w", err)
	}
	file := os.NewFile(uintptr(fileFD), path)
	if file == nil {
		_ = unix.Close(fileFD)
		return true, fmt.Errorf("pin removal tombstone")
	}
	defer file.Close()
	opened, statErr := file.Stat()
	if statErr != nil {
		return true, fmt.Errorf("inspect pinned removal tombstone: %w", statErr)
	}
	fileStat, fileOK := opened.Sys().(*syscall.Stat_t)
	if !fileOK || opened.Mode()&os.ModeSymlink != 0 || !opened.Mode().IsRegular() ||
		opened.Mode().Perm() != 0600 || fileStat.Uid != expectedUID || fileStat.Gid != expectedGID ||
		fileStat.Nlink != 1 || opened.Size() != int64(len(coreRemovalTombstoneRecord)) {
		return true, fmt.Errorf("refusing unsafe or modified removal tombstone")
	}
	content, readErr := io.ReadAll(io.LimitReader(file, int64(len(coreRemovalTombstoneRecord)+1)))
	var after unix.Stat_t
	afterErr := unix.Fstatat(parentFD, filepath.Base(path), &after, unix.AT_SYMLINK_NOFOLLOW)
	finalParent, finalParentErr := os.Lstat(parentPath)
	if readErr != nil || afterErr != nil || finalParentErr != nil ||
		!os.SameFile(openedParent, finalParent) || fileStat.Dev != uint64(after.Dev) ||
		fileStat.Ino != after.Ino || fileStat.Mode != after.Mode || fileStat.Uid != after.Uid ||
		fileStat.Gid != after.Gid || fileStat.Nlink != after.Nlink || fileStat.Size != after.Size ||
		string(content) != coreRemovalTombstoneRecord {
		return true, errors.Join(
			fmt.Errorf("removal tombstone changed during startup attestation"),
			readErr,
			afterErr,
			finalParentErr,
		)
	}
	return true, nil
}

func main() {
	removalInProgress, err := inspectCoreStartupRemoval(inspectCoreRemovalTombstone)
	if err != nil {
		log.Fatalf("[SYSWARDEN-Core] Refusing startup while removal state is unsafe: %v", err)
	}
	if removalInProgress {
		log.Fatal("[SYSWARDEN-Core] Refusing startup while the removal barrier is present")
	}

	if err := config.VerifyNativeUpdateDebt(context.Background()); err != nil {
		log.Fatalf("[SYSWARDEN-Core] Refusing unresolved native update state: %v", err)
	}
	// The service has no arguments. A review, including a refused one, must
	// never fall through to service activation or firewall initialization.
	if len(os.Args) > 1 {
		if len(os.Args) == 2 && (os.Args[1] == cloudflareObserve || os.Args[1] == cloudflareCompare || os.Args[1] == cloudflareChains || os.Args[1] == cloudflareReplay || os.Args[1] == cloudflareChanges) {
			gate := observationGate{load: config.LoadConfig, verify: config.RequireExecutableBoundActivation, policy: config.LoadedActivationPolicy}
			if err := reviewCloudflare(os.Stdin, os.Stdout, gate, os.Args[1]); err != nil {
				log.Fatal("[SYSWARDEN-Core] Cloudflare observation refused")
			}
			return
		}
		if len(os.Args) == 2 && (os.Args[1] == barracudaObserve || os.Args[1] == barracudaCompare || os.Args[1] == barracudaTimeline || os.Args[1] == barracudaReplay || os.Args[1] == barracudaFrames) {
			gate := observationGate{load: config.LoadConfig, verify: config.RequireExecutableBoundActivation, policy: config.LoadedActivationPolicy}
			if err := reviewBarracuda(os.Stdin, os.Stdout, gate, os.Args[1]); err != nil {
				log.Fatal("[SYSWARDEN-Core] Barracuda observation refused")
			}
			return
		}
		var accepted bool
		if len(os.Args) == 2 {
			switch os.Args[1] {
			case "--v5-journal-receipt":
				accepted = journal.ReviewPublication(os.NewFile(3, "journal-directory"),
					os.NewFile(4, "review-grant"), os.Stdout, time.Now)
			case "--v5-journal-pair-receipt":
				accepted = journal.ExportPublicationPair(os.NewFile(3, "journal-directory"),
					os.NewFile(4, "pair-grant"), os.Stdout, time.Now)
			case "--v5-compare-journal-pair":
				accepted = journal.ComparePublicationPair(os.NewFile(3, "journal-directory"),
					os.NewFile(4, "pair-grant"), os.NewFile(5, "earlier-receipt"),
					os.NewFile(6, "later-receipt"), time.Now)
			case "--v5-compare-journal-receipt":
				accepted = journal.ComparePublication(os.NewFile(3, "journal-directory"),
					os.NewFile(4, "comparison-grant"), os.NewFile(5, "receipt"), time.Now)
			}
		}
		if !accepted {
			log.Fatal("[SYSWARDEN-Core] Private journal review refused")
		}
		return
	}
	if err := config.LoadRuntimeConfig(); err != nil {
		log.Fatalf("[SYSWARDEN-Core] Refusing invalid modular config: %v", err)
	}
	if err := config.RequireExecutableBoundActivation(); err != nil {
		log.Fatalf("[SYSWARDEN-Core] Refusing unapproved executable activation: %v", err)
	}
	firewallBackend, err := config.FirewallBackendForMutation()
	if err != nil {
		log.Fatalf("[SYSWARDEN-Core] Refusing firewall backend: %v", err)
	}

	// Reserve HA v2 ownership before log compaction or shared startup.
	haStartupLease, err := network.ReserveHAStartupLease()
	if err != nil {
		log.Fatalf("[SYSWARDEN-Core] Failed to reserve HA runtime: %v", err)
	}
	defer haStartupLease.Close()

	// Keep bounded file logging independent of the service journal.
	_ = os.MkdirAll("/var/log/syswarden", 0750)
	logFile, err := logger.OpenCoreProcessLog("/var/log/syswarden/core.log")
	if err == nil {
		defer func() { _ = logFile.Close() }()
		log.SetOutput(logger.CoreProcessOutput(os.Stdout, logFile, os.Stderr))
	} else {
		log.Printf("[SYSWARDEN-Core] File logging unavailable; system journal output continues: %v", err)
	}

	log.Println("[SYSWARDEN-Core] Starting Next-Gen WAF Daemon...")

	// Ensure the native package root exists for runtime assets.
	_ = os.MkdirAll(runtimepaths.InstallRoot(), 0750)
	telemetryLogger := logger.NewLogger("/var/log/syswarden/waf.json")
	telemetryLogger.Info("SYSwarden Core Daemon initialized")

	// Initialize Firewall Manager
	fwManager, err := firewall.NewManager(firewallBackend)
	if err != nil {
		haStartupLease.Close()
		log.Fatalf("[SYSWARDEN-Core] Failed to initialize firewall: %v", err)
	}
	log.Printf("[SYSWARDEN-Core] Firewall backend initialized: %s", fwManager.Name())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fwManager, closeRuntimeHistory, err := network.PrepareRuntimeLifecycle(ctx, fwManager)
	if err != nil {
		haStartupLease.Close()
		log.Fatalf("[SYSWARDEN-Core] Failed to initialize native runtime history: %v", err)
	}
	defer closeRuntimeHistory()

	// The maintenance runtime keeps expiry, HA and control ownership alive even
	// when optional detection and log ingestion have not been selected.
	waapEnabled := viper.GetBool("waap.enabled")
	bridgeEnabled := viper.GetBool("waap.log_bridge_enabled")
	var threatEngine *engine.Engine
	if waapEnabled {
		waapConfig := network.LoadWAAPConfig()
		threatEngine, err = engine.NewEngine(runtimepaths.Signatures(), waapConfig.Threshold, int(waapConfig.Window.Seconds()))
		if err != nil {
			haStartupLease.Close()
			log.Fatalf("[SYSWARDEN-Core] Failed to initialize threat engine: %v", err)
		}
		log.Printf("[SYSWARDEN-Core] Loaded %d threat signatures", threatEngine.RuleCount())
	}

	// Start HA before exposing any daemon-originated firewall writer. In HA v2
	// mode this returns the fail-closed replicated manager used by every worker.
	fwManager, err = network.StartHAServerContextWithLease(ctx, fwManager, haStartupLease)
	if err != nil {
		haStartupLease.Close()
		log.Fatalf("[SYSWARDEN-Core] Failed to initialize HA runtime: %v", err)
	}
	controlServer, err := network.StartRuntimeControlServer(fwManager)
	if err != nil {
		log.Fatalf("[SYSWARDEN-Core] Failed to start runtime control: %v", err)
	}
	defer controlServer.Stop()

	var udsServer *network.UDSServer
	if waapEnabled && bridgeEnabled {
		udsServer = network.NewUDSServer(ctx, "/run/syswarden.sock", threatEngine, fwManager, telemetryLogger)
		if err := udsServer.Start(); err != nil {
			controlServer.Stop()
			log.Fatalf("[SYSWARDEN-Core] Failed to start UDS server: %v", err)
		}
	}

	// Start Native Telemetry Worker
	var wg sync.WaitGroup
	toLoggerRuleContext := func(evidence telemetry.RuleEvidence) logger.RuleContext {
		return logger.RuleContext{
			RuleID:                  evidence.RuleID,
			RiskCategory:            evidence.RiskCategory,
			RuleAction:              evidence.RuleAction,
			EffectiveThreshold:      evidence.EffectiveThreshold,
			EffectiveWindowSeconds:  evidence.EffectiveWindowSeconds,
			SignatureCatalogVersion: evidence.SignatureCatalogVersion,
			SignatureCatalogSHA256:  evidence.SignatureCatalogSHA256,
			RiskModelVersion:        evidence.RiskModelVersion,
			MetricEligible:          evidence.MetricEligible,
			ObservedAt:              evidence.ObservedAt,
			ObservationModel:        evidence.ObservationModel,
			ObservationDisposition:  evidence.ObservationDisposition,
		}
	}
	if viper.GetBool("security.detection_enabled") {
		telemetry.StartWorker(
			ctx,
			&wg,
			fwManager,
			telemetryLogger.LogAllowed,
			func(ip, jail, payload string, evidence telemetry.RuleEvidence) {
				telemetryLogger.LogShadowAlertWithRule(ip, jail, payload, toLoggerRuleContext(evidence))
			},
			func(ip, jail, payload string, evidence telemetry.RuleEvidence) {
				telemetryLogger.LogDetectedWithRule(ip, jail, payload, toLoggerRuleContext(evidence))
			},
		)

	}

	// Start SaaS Monitors Downloader
	saasDownloader := network.NewSaasMonitorDownloader(telemetryLogger)
	saasDownloader.Start()

	// Start L7 WAAP Analytics Engine (Log Forwarder)
	var waapEngine *network.WAAPEngine
	if waapEnabled {
		waapEngine = network.NewWAAPEngine(fwManager, telemetryLogger, threatEngine)
		waapEngine.StartContext(ctx)
	}

	// Start the selected local hardening checks. These checks are not a
	// compliance assessment.
	security.StartComplianceWatchdog(ctx, &wg, telemetryLogger)
	controlServer.MarkInitialized()

	// Handle Graceful Shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	log.Println("[SYSWARDEN-Core] Shutting down gracefully...")
	cancel()
	controlServer.Stop()
	if udsServer != nil {
		udsServer.Stop()
	}
	wg.Wait()
	if waapEngine != nil {
		waapEngine.Wait()
	}
	telemetryLogger.Close()
}
