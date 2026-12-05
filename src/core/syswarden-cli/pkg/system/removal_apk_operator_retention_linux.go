//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- APK Q1 registration metadata uses SHA-1 inside the independently SHA-256-bound native database.
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"syswarden-cli/config"
)

type erasedAPKOperatorGate struct {
	absent  bool
	barrier *erasedAPKBarrierDisposition
}

func inspectErasedAPKLauncherForOperatorRetention(ctx context.Context, barrier *erasedAPKBarrierDisposition) (*apkLauncherLifecycleRemoval, error) {
	store, err := openAPKLauncherLifecycleStore(ctx, "/", false)
	if err != nil {
		return nil, err
	}
	store.erasedOperatorGate = &erasedAPKOperatorGate{barrier: barrier}
	owner, err := inspectAPKLauncherLifecycleSource(store, false, nil, false, true)
	if err != nil {
		return nil, errors.Join(err, store.close())
	}
	return owner, nil
}

// RetainErasedAPKOperatorConfiguration is limited to one completed historical
// upgrade whose own pre-deinstall already recorded its original barrier and
// launcher retirement. The only publishable object is a reviewed preservation
// decision. Both original directory and APK database locks span the decision.
func RetainErasedAPKOperatorConfiguration(ctx context.Context, apply bool, digest string) (plan OperatorConfigurationRetentionPlan, decision string, result error) {
	if ctx == nil || os.Geteuid() != 0 || !IsAlpine() || apply != validSHA256(digest) || !apply && digest != "" {
		return plan, "", errors.New("APK configuration retention requires an exact Alpine recovery request")
	}
	err := withErasedAPKRecovery(ctx, nil, func(_ *apkLauncherLifecycleRemoval, guard func() error) error {
		const directory = "/etc/syswarden/config"
		var err error
		if apply {
			plan, decision, err = applyOperatorConfigurationRetention(directory, "/var/backups", digest, guard)
			return err
		}
		plan, err = inspectOperatorConfigurationRetention(directory)
		if err != nil {
			return err
		}
		return guard()
	})
	return plan, decision, err
}

func withErasedAPKRecovery(ctx context.Context, barrier *erasedAPKBarrierDisposition, visit func(*apkLauncherLifecycleRemoval, func() error) error) (result error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !IsAlpine() {
		return errors.New("erased APK recovery requires a live Alpine root")
	}
	name, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return err
	}
	archive, err := erasedAPKRecoveryArchive(name)
	if err != nil {
		return err
	}
	expected, err := standalonePayloadDigests()
	if err != nil {
		return err
	}
	payload, err := openExistingPinnedServiceDirectory(archive)
	if err != nil {
		return err
	}
	defer payload.close()
	private, err := openExistingPinnedServiceDirectory(apkRecoveryParent)
	if err != nil {
		return err
	}
	defer private.close()
	if barrier != nil {
		statePath, err := barrier.directoryLocation(filepath.Dir(RemovalTombstonePath))
		if err != nil {
			return err
		}
		state, err := openExistingPinnedServiceDirectory(statePath)
		if err != nil {
			return err
		}
		defer state.close()
		barrier.state, barrier.private = state, private
	}
	initial, err := inspectStandalonePayload(payload, expected)
	if err != nil || filepath.Base(archive) != "apk-payload-"+initial.digest {
		return errors.Join(errors.New("original APK recovery payload differs from its archive identity"), err)
	}
	owner, err := inspectErasedAPKLauncherForOperatorRetention(ctx, barrier)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, owner.close()) }()
	execution := owner.execution
	if execution == nil || owner.reference != owner.currentReference || owner.reference.Kind != "execution" ||
		len(execution.retirement) == 0 || execution.transfer != nil || execution.record.Binding.CandidateCLISHA256 != expected["bin/syswarden-cli"] {
		return errors.New("APK configuration retention lacks the original directly retired execution")
	}
	raw, err := execution.readRecord("execution-plan.json")
	var original apkExecutionPlan
	if err != nil || apkTransitionDigest(raw) != owner.reference.PlanSHA256 || decodeAPKTransitionJSON(raw, &original) != nil ||
		original.SourceExecutableFence != nativeHistoricalExecutionFence || original.RuntimeActivationPending ||
		original.DatabaseLock == nil || original.CandidateCLISHA256 != expected["bin/syswarden-cli"] {
		return errors.New("APK retirement lacks the original package execution and database authority")
	}
	lock, err := openAPKDatabaseLock(ctx, "/", original.DatabaseLock, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	guard := func() error {
		if err := config.VerifyAPKRecoveryOtherNativeDebt(ctx); err != nil {
			return err
		}
		if err := owner.revalidate(); err != nil {
			return err
		}
		if err := owner.attestTerminal(); err != nil {
			return err
		}
		observed, err := config.VerifyAPKOperatorRetentionJournal(ctx, owner.reference.PlanSHA256, apkTransitionDigest(execution.retirement), original.CandidateCLISHA256)
		if err != nil {
			return err
		}
		if err := lock.Revalidate(ctx); err != nil {
			return err
		}
		for _, absent := range []string{"opt/syswarden", "var/lib/dpkg", "var/lib/rpm", "usr/lib/sysimage/rpm"} {
			if _, err := owner.store.anchor.Lstat(absent); !errors.Is(err, os.ErrNotExist) {
				return errors.Join(errors.New("APK retention requires an erased native payload and unambiguous manager"), err)
			}
		}
		database, err := captureAPKHookDatabase(ctx, "/")
		if err != nil {
			return err
		}
		_, world, err := apkLauncherReadFile(ctx, owner.store.anchor, "etc/apk/world", 1<<20, syscall.S_IFREG|0644, true)
		if err != nil {
			return err
		}
		if err := verifyErasedAPKRegistration(observed, original.CandidateAPKChecksum, world, database, owner.store.erasedOperatorGate.absent); err != nil {
			return err
		}
		privateInfo, err := private.file.Stat()
		if err != nil || privateInfo.Mode() != os.ModeDir|0700 || !serviceFileOwnedByCurrentUser(privateInfo) {
			return errors.New("APK recovery parent is not the original private directory")
		}
		if err := attestRetainedDirectoryParent(apkRecoveryParent, private, false); err != nil {
			return err
		}
		if err := attestRetainedDirectoryParent(archive, payload, false); err != nil {
			return err
		}
		current, err := inspectStandalonePayload(payload, expected)
		if err != nil || !sameRetainedDirectorySnapshot(initial, current, false) {
			return errors.Join(errors.New("retained APK files changed before configuration review"), err)
		}
		active, err := os.Stat("/proc/self/exe")
		named, namedErr := payload.root.Lstat("bin/syswarden-cli")
		if err != nil || namedErr != nil || !os.SameFile(active, named) {
			return errors.New("APK recovery is not executing the original retained CLI inode")
		}
		if barrier != nil {
			if original.HookDirectoryOrigin != nil {
				if err := config.RequireReleasedAPKHookDirectory(execution.journal, "/", owner.reference.PlanSHA256, 0, 0); err != nil {
					return err
				}
			}
			return barrier.guard(owner, observed, private)
		}
		return operatorConfigurationRetentionGuard()
	}
	if err := guard(); err != nil {
		return err
	}
	return visit(owner, guard)
}

func erasedAPKRecoveryArchive(name string) (string, error) {
	archive := filepath.Dir(filepath.Dir(name))
	if filepath.Clean(name) != name || name != filepath.Join(archive, "bin/syswarden-cli") ||
		filepath.Dir(archive) != apkRecoveryParent || !strings.HasPrefix(filepath.Base(archive), "apk-payload-") ||
		!validSHA256(strings.TrimPrefix(filepath.Base(archive), "apk-payload-")) {
		return "", errors.New("APK configuration retention requires the exact private recovery CLI")
	}
	return archive, nil
}

func committedAPKOperatorConfiguration(observed *config.APKOperatorRetentionSnapshot) (committedWorld, committedDatabase []byte, err error) {
	if observed == nil || len(observed.Installed) == 0 {
		return nil, nil, errors.New("APK retention lacks a closed native package observation")
	}
	var snapshot []apkTransitionHostEntry
	if err := decodeAPKTransitionJSON(observed.HostSnapshot, &snapshot); err != nil {
		return nil, nil, err
	}
	for _, entry := range snapshot {
		switch entry.Path {
		case "etc/apk/world", "lib/apk/db/installed":
			if entry.Absent || entry.LinkTarget != "" || entry.Identity.Mode != syscall.S_IFREG|0644 ||
				entry.Identity.UID != 0 || entry.Identity.GID != 0 || entry.Identity.Inode == 0 || entry.Identity.Links != 1 ||
				entry.Identity.Size != int64(len(entry.Content)) || len(entry.Content) == 0 {
				return nil, nil, errors.New("APK closed native configuration has invalid original metadata")
			}
			destination := &committedWorld
			if entry.Path == "lib/apk/db/installed" {
				destination = &committedDatabase
			}
			if *destination != nil {
				return nil, nil, errors.New("APK closed native configuration contains a duplicate original")
			}
			*destination = entry.Content
		}
	}
	if len(committedWorld) == 0 || !bytes.Equal(committedDatabase, observed.Installed) {
		return nil, nil, errors.New("APK closed snapshot differs from its acknowledged installed database")
	}
	return committedWorld, committedDatabase, nil
}

func verifyErasedAPKRegistration(observed *config.APKOperatorRetentionSnapshot, checksum string, world, database []byte, gateAbsent bool) error {
	committedWorld, committedDatabase, err := committedAPKOperatorConfiguration(observed)
	if err != nil {
		return err
	}
	records, err := parseAPKLauncherRegistrations(committedDatabase)
	if err != nil {
		return err
	}
	for _, packageName := range nativeProductPackageNames {
		if _, exists := records[packageName]; exists {
			if gateAbsent {
				if err := attestErasedAPKRecoveryHook(records, packageName); err != nil {
					return err
				}
			}
			return attestAPKRemovalNativeState(committedWorld, committedDatabase, world, database,
				apkRemovalNativeIdentity{packageName, observed.CandidateVersion, checksum})
		}
	}
	return errors.New("original APK observation contains no supported product registration")
}

// This registration accounts only for the missing hook in the already closed
// package image. It never proves ownership of the shared directory itself.
func attestErasedAPKRecoveryHook(records map[string]apkLauncherRegistration, selected string) error {
	const directory = apkTransitionGateDirectory
	const hook = directory + "/syswarden-recovery"
	for name, record := range records {
		for path := range record.entries {
			if path == directory || strings.HasPrefix(path, directory+"/") {
				if name != selected || (path != directory && path != hook) {
					return errors.New("erased APK hook directory had another registered claimant")
				}
			}
		}
	}
	source := []byte(apkRecoveryHookSource)
	record := records[selected]
	var digest []byte
	switch record.flags {
	case "":
		sum := sha1.Sum(source) // #nosec G401 -- APK Q1 file metadata is compared within the authenticated database.
		digest = sum[:]
	case "S":
		sum := sha256.Sum256(source)
		digest = sum[:20]
	default:
		return errors.New("erased APK recovery hook has unsupported native checksum flags")
	}
	dir, leaf := record.entries[directory], record.entries[hook]
	if dir.mode != syscall.S_IFDIR|0755 || dir.checksumSeen || leaf.mode != syscall.S_IFREG|0755 ||
		!leaf.metadata || !leaf.checksumSeen || leaf.checksum != "Q1"+base64.StdEncoding.EncodeToString(digest) {
		return errors.New("erased APK recovery hook differs from its closed native registration")
	}
	return nil
}
