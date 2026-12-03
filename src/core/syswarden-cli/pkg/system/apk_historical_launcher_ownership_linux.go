//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"syswarden-cli/config"

	"golang.org/x/sys/unix"
)

const historicalNativeLauncher = config.APKHistoricalLauncherDisposition

type historicalLauncherPhase uint8

const (
	historicalLauncherReview historicalLauncherPhase = iota
	historicalLauncherUpgrade
	historicalLauncherCommitted
	historicalLauncherRetiring
)

type apkHistoricalLauncherAuthority struct {
	source            config.APKHistoricalLauncherOwnership
	handles           [2]string
	candidateChecksum string
	candidateVersion  string
	phase             historicalLauncherPhase
}

// The signed archive supplies the link target. APK's native digest for these
// links covers an empty stream and cannot establish the target on its own.
func historicalLauncherSource(plan apkTransitionPlan, targets *apkLauncherTargetProposal) *config.APKHistoricalLauncherOwnership {
	s := plan.HistoricalSource
	if plan.ManagedHookParent == nil || !plan.Policy.inactive() || plan.PackageName != "syswarden" || plan.InstalledVersion != "v4.10.4" || s == nil || s.Contract != apkHistoricalSourceContract || s.Source.Version != plan.InstalledVersion || targets == nil || targets.OriginalObjects == nil ||
		!validSHA256(s.Source.Artifact.SHA256) || !validSHA256(s.Source.ManifestSHA256) || !validSHA256(s.RegistrationSHA256) || !validAPKRetentionChecksum(s.APKChecksum) {
		return nil
	}
	for i, path := range apkLauncherPaths {
		alias := targets.Aliases[i]
		id := alias.Identity
		if !validSHA256(targets.OriginalObjects.AliasHandleSHA256[i]) || targets.OriginalObjects.AliasHandleSHA256[0] == targets.OriginalObjects.AliasHandleSHA256[1] ||
			alias.Absent || alias.ContentSHA256 != "" || alias.LinkTarget != apkLauncherTargets[i] || id.Mode != syscall.S_IFLNK|0777 || id.UID != 0 || id.GID != 0 || id.Links != 1 || id.Device == 0 || id.Inode == 0 || id.Size != int64(len(alias.LinkTarget)) {
			return nil
		}
		count := 0
		for _, member := range s.Source.Archive.Members {
			if member.Path != path {
				continue
			}
			if member.Kind != "symlink" || member.Mode != 0 || member.Target != alias.LinkTarget || member.Size != int64(len(alias.LinkTarget)) || member.SHA256 != apkTransitionDigest([]byte(alias.LinkTarget)) {
				return nil
			}
			count++
		}
		if count != 1 {
			return nil
		}
		for _, member := range plan.Inventory {
			if member.Path == path {
				return nil
			}
		}
	}
	return &config.APKHistoricalLauncherOwnership{SourceArchiveSHA256: s.Source.Artifact.SHA256, SourceManifestSHA256: s.Source.ManifestSHA256, SourceRegistrationSHA256: s.RegistrationSHA256, SourceAPKChecksum: s.APKChecksum}
}

func proposeHistoricalLauncherOwnership(ctx context.Context, host string, plan apkTransitionPlan, targets *apkLauncherTargetProposal) (result error) {
	source := historicalLauncherSource(plan, targets)
	if source == nil {
		return nil
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	directory, err := root.Open("usr/local/bin")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	for _, path := range apkLauncherPaths {
		clean, err := originalHistoricalAliasMetadata(directory, filepath.Base(path))
		if err != nil || !clean {
			return err
		}
	}
	records, err := readHistoricalLauncherRegistrations(ctx, root)
	if err != nil {
		return err
	}
	if err := checkHistoricalLauncherClaims(records, *source, plan.CandidateAPKChecksum, plan.CandidateVersion, historicalLauncherReview); err != nil {
		return err
	}
	targets.Schema, targets.Purpose, targets.HistoricalOwnership = config.APKHistoricalLauncherTargetSchema, config.APKHistoricalLauncherTargetPurpose, source
	return nil
}

func readHistoricalLauncherRegistrations(ctx context.Context, root *os.Root) (map[string]apkLauncherRegistration, error) {
	_, raw, err := apkLauncherReadFile(ctx, root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, syscall.S_IFREG|0644, true)
	if err != nil {
		return nil, err
	}
	return parseAPKLauncherRegistrations(raw)
}

func checkHistoricalLauncherClaims(records map[string]apkLauncherRegistration, source config.APKHistoricalLauncherOwnership, checksum, candidateVersion string, phase historicalLauncherPhase) error {
	selected, exists := records["syswarden"]
	original := exists && selected.architecture == "x86_64" && selected.version == "4.10.4" && selected.checksum == source.SourceAPKChecksum && apkTransitionDigest([]byte(selected.raw)) == source.SourceRegistrationSHA256
	_, competing := records["syswarden-base"]
	candidate := exists && selected.architecture == "x86_64" && selected.version == strings.TrimPrefix(candidateVersion, "v")+"-r0" && selected.checksum == checksum
	allowed := false
	switch phase {
	case historicalLauncherReview:
		allowed = original
	case historicalLauncherUpgrade:
		allowed = original || candidate
	case historicalLauncherCommitted:
		allowed = candidate
	case historicalLauncherRetiring:
		allowed = candidate || !exists
	}
	if competing || !allowed {
		return errors.New("historical launcher ownership has a different native product registration")
	}

	for _, path := range apkLauncherPaths {
		for name, record := range records {
			_, owns := record.entries[path]
			if owns != (original && name == "syswarden") {
				return errors.New("historical launcher has a missing or competing native claim")
			}
		}
	}
	return nil
}

func (h *APKLauncherCustody) bindHistoricalLauncherOwnership(plan apkExecutionPlan, preparing bool) (result error) {
	targets := plan.LauncherTargets
	if targets == nil || targets.HistoricalOwnership == nil {
		for _, alias := range h.record.Aliases {
			if alias.Disposition == historicalNativeLauncher {
				return errors.New("APK launcher retirement was never approved for this execution")
			}
		}
		return nil
	}
	if targets.Schema != config.APKHistoricalLauncherTargetSchema || targets.Purpose != config.APKHistoricalLauncherTargetPurpose || plan.ManagedHookParent == nil || plan.SourceExecutableFence != nativeHistoricalExecutionFence || !plan.LauncherLineage.Absent || plan.LauncherTransfer != nil || plan.RuntimeActivationPending || !validSHA256(plan.PreparationSHA256) {
		return errors.New("APK source alias grant is outside the approved historical migration")
	}
	path := filepath.Join(h.host, strings.TrimPrefix(apkTransitionRoot, "/"), plan.PreparationSHA256)
	dir, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(dir)) }()
	raw, err := readAPKTransitionBytes(dir, "plan.json", 1<<20)
	var prep apkTransitionPlan
	if err != nil || apkTransitionDigest(raw) != plan.PreparationSHA256 || decodeAPKTransitionJSON(raw, &prep) != nil || prep.Artifact.SHA256 != plan.CandidateSHA256 || prep.CandidateAPKChecksum != plan.CandidateAPKChecksum || !validAPKRetentionChecksum(plan.CandidateAPKChecksum) {
		return errors.New("APK historical launcher grant lacks its authenticated preparation")
	}
	source := historicalLauncherSource(prep, targets)
	if source == nil || *source != *targets.HistoricalOwnership {
		return errors.New("APK prospective launcher grant differs from its source archive")
	}
	for i, alias := range h.record.Aliases {
		disposition := historicalNativeLauncher
		if preparing {
			disposition = "retained-administrator"
		}
		if alias.Disposition != disposition || alias.Path != apkLauncherPaths[i] || alias.Original != targets.Aliases[i] || alias.Committed != alias.Original || !alias.ProductDependency || alias.CreationSHA256 != "" {
			return errors.New("historical APK launcher receipt conflicts with approved ownership")
		}
	}
	if preparing {
		records, err := readHistoricalLauncherRegistrations(h.ctx, h.anchor)
		if err != nil {
			return err
		}
		if err := checkHistoricalLauncherClaims(records, *source, plan.CandidateAPKChecksum, prep.CandidateVersion, historicalLauncherReview); err != nil {
			return err
		}
		for i := range h.record.Aliases {
			h.record.Aliases[i].Disposition = historicalNativeLauncher
		}
	}
	phase := historicalLauncherCommitted
	if preparing {
		phase = historicalLauncherUpgrade
	}
	h.historical = &apkHistoricalLauncherAuthority{source: *source, handles: targets.OriginalObjects.AliasHandleSHA256, candidateChecksum: plan.CandidateAPKChecksum, candidateVersion: prep.CandidateVersion, phase: phase}
	return nil
}

func (h *APKLauncherCustody) revalidateHistoricalLauncherClaims() error {
	if h.historical == nil {
		return nil
	}
	records, err := readHistoricalLauncherRegistrations(h.ctx, h.anchor)
	if err != nil {
		return err
	}
	auth := h.historical
	phase := auth.phase
	if phase == historicalLauncherCommitted && len(h.retirement) != 0 {
		phase = historicalLauncherRetiring
	}
	return checkHistoricalLauncherClaims(records, auth.source, auth.candidateChecksum, auth.candidateVersion, phase)
}

// The protected parent anchors llistxattr without dereferencing the symlink.
func originalHistoricalAliasMetadata(directory *os.File, name string) (bool, error) {
	var parent, leaf unix.Statx_t
	fd := int(directory.Fd())
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &parent); err != nil {
		return false, err
	}
	if err := unix.Statx(fd, name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &leaf); err != nil {
		return false, err
	}
	count, err := unix.Llistxattr(fmt.Sprintf("/proc/self/fd/%d/%s", fd, name), nil)
	return count == 0 && parent.Mask&unix.STATX_MNT_ID != 0 && leaf.Mask&unix.STATX_MNT_ID != 0 && parent.Mnt_id == leaf.Mnt_id, err
}

func (h *APKLauncherCustody) checkHistoricalLauncherGeneration(index int, name string) (result error) {
	if h.historical == nil {
		return nil
	}
	file := h.aliasPins[index]
	if file == nil {
		return errors.New("historical launcher has no pinned generation")
	}
	directory, err := h.aliases.Open(".")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	clean, err := originalHistoricalAliasMetadata(directory, name)
	if err != nil || !clean {
		return errors.Join(errors.New("historical launcher mount or extended metadata changed"), err)
	}
	digest, err := apkLauncherHandleDigest(int(file.Fd()), "", unix.AT_EMPTY_PATH)
	named, namedErr := apkLauncherHandleDigest(int(directory.Fd()), name, 0)
	if err != nil || namedErr != nil || named != digest || digest != h.historical.handles[index] {
		return errors.Join(errors.New("historical launcher generation differs from its reviewed object"), err, namedErr)
	}
	return nil
}

func (h *APKLauncherCustody) canRetireAlias(alias apkLauncherEntry) bool {
	return alias.Disposition == "product-created" || h.historical != nil && alias.Disposition == historicalNativeLauncher
}
