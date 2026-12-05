//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"syswarden-cli/config"
	"syswarden-cli/pkg/cronstate"
	"syswarden-cli/pkg/platformpaths"
)

func checkHistoricalDEBThreatList(ctx context.Context) error {
	return config.CheckHistoricalNativeThreatList(ctx, "/etc/syswarden/config", platformpaths.LegacyConfig)
}

func revalidateHistoricalDEBThreatList(ctx context.Context, plan *nativeUpdatePreparation, monitor *nativeUpdateMonitor) error {
	if plan.Mode != "active" || !nativeUpdateHistoricalDEBRelations(plan) {
		return nil
	}
	if err := checkHistoricalDEBThreatList(ctx); err != nil {
		return err
	}
	if monitor != nil {
		return monitor.Revalidate(ctx)
	}
	return nil
}

type nativeUpdateHistoricalFenceIntent struct {
	Schema          string                           `json:"schema"`
	ExecutionSHA256 string                           `json:"execution_sha256"`
	Coordinator     apkNativeProcess                 `json:"coordinator"`
	Fence           nativeHistoricalExecutableIntent `json:"fence"`
}

type nativeUpdateHistoricalFenced struct {
	Schema          string                      `json:"schema"`
	ExecutionSHA256 string                      `json:"execution_sha256"`
	IntentSHA256    string                      `json:"intent_sha256"`
	Executable      nativeActivationRuntimeFile `json:"executable"`
}

type nativeUpdateDispatchIntent struct {
	Schema          string `json:"schema"`
	ExecutionSHA256 string `json:"execution_sha256"`
	ArmedSHA256     string `json:"armed_sha256"`
}

func nativeUpdateRequiredExecutableFence(plan *nativeUpdatePreparation) (string, error) {
	if plan == nil {
		return "", errors.New("native executable fence plan is unavailable")
	}
	_, candidate, err := nativeUpdateCronWriterMember(plan.Candidate.Archive)
	if err != nil || !candidate {
		return "", err
	}
	_, source, err := nativeUpdateCronWriterMember(plan.Source.Archive)
	if err != nil || source {
		return "", err
	}
	if plan.Format == packageFormatDEB {
		_, admission, err := nativeUpdateAdmissionMember(plan.Source.Archive)
		if err != nil {
			return "", err
		}
		if admission {
			return "", errors.New("historical source admission requires its original executable; migration needs a source that already supplies the private scheduling lock")
		}
	}
	switch plan.SourceContract {
	case nativeUpdateProtocol, "historical-4.10.4-deb-noop-upgrade-v1", "historical-4.10.4-rpm-manager-refresh-v1":
		return nativeHistoricalExecutionFence, nil
	default:
		return "", errors.New("historical scheduling writer has no authenticated lifecycle contract")
	}
}

func normalizeNativeHistoricalPayload(owner *nativeHistoricalExecutable, actual apkTransitionIdentity) (apkTransitionIdentity, error) {
	if owner == nil || actual != owner.fenced.Identity {
		return apkTransitionIdentity{}, errors.New("historical source differs from the held exact permission fence")
	}
	if err := owner.Validate(false); err != nil {
		return apkTransitionIdentity{}, err
	}
	return owner.original.Identity, nil
}

func acquireNativeUpdateHistoricalFence(ctx context.Context, d *pinnedServiceDirectory, digest string, plan *nativeUpdatePreparation, coordinator apkNativeProcess, monitor *nativeUpdateMonitor, approvalRaw []byte) error {
	if d == nil || monitor == nil || monitor.cron != nil || plan == nil || plan.historical != nil || !validSHA256(digest) {
		return errors.New("native historical fence custody is incomplete")
	}
	required, err := nativeUpdateRequiredExecutableFence(plan)
	if err != nil || required != nativeHistoricalExecutionFence {
		return errors.Join(errors.New("native historical fence is outside the reviewed execution"), err)
	}
	member, found := nativeUpdateArchiveMember(plan.Source.Archive, qualificationPackageCLIPath)
	if !found {
		return errors.New("authenticated historical CLI is missing")
	}
	file, err := os.OpenFile("/"+qualificationPackageCLIPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	original, readErr := historicalNativeFile(file)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || original.SHA256 != member.SHA256 || original.Identity.Size != member.Size || int64(original.Identity.Mode&07777) != member.Mode {
		return errors.Join(errors.New("historical CLI differs from authenticated source payload"), readErr, closeErr)
	}
	if coordinator.Executable.Identity.Device == original.Identity.Device && coordinator.Executable.Identity.Inode == original.Identity.Inode {
		return errors.New("historical source cannot coordinate its own executable fence")
	}
	intentSHA := ""
	owner, err := acquireHistoricalNativeExecutable(ctx, "/", qualificationPackageCLIPath, original, func(fence nativeHistoricalExecutableIntent) error {
		if err := revalidateHistoricalDEBThreatList(ctx, plan, monitor); err != nil {
			return err
		}
		record := nativeUpdateHistoricalFenceIntent{"syswarden-native-update-source-fence/v1", digest, coordinator, fence}
		raw, err := apkExecutionJSON(record)
		if err != nil {
			return err
		}
		intentSHA = apkTransitionDigest(raw)
		if err := writeAPKTransitionBytes(d, "execution-approval.json", approvalRaw); err != nil {
			return err
		}
		return writeAPKTransitionBytes(d, "source-fence-intent.json", raw)
	})
	if err != nil {
		return err
	}
	monitor.cron = &nativeCronWriterCustody{historical: owner, acquire: func() (nativeCronWriterLease, error) { return cronstate.AcquireWriterLease("/", 0, 0) }}
	plan.historical = owner
	if err := nativeUpdateWrite(d, "source-fenced.json", nativeUpdateHistoricalFenced{"syswarden-native-update-source-fenced/v1", digest, intentSHA, owner.fenced}); err != nil {
		return err
	}
	return owner.Validate(false)
}

func nativeUpdateHistoricalUnattempted(d *pinnedServiceDirectory) error {
	for _, name := range []string{"native-dispatch-intent.json", "native-started.json", "native-result.json", "native-output.log", "native-hook-pre-remove.json", "native-hook-pre-install.json", "native-hook-post-remove.json", "native-hook-post-install.json", "observed.json", "resources-closed.json", "terminal-closed.json"} {
		if _, err := d.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("historical source recovery refuses possible native dispatch or terminal evidence"), err)
		}
	}
	return nil
}

func readNativeUpdateHistoricalIntent(ctx context.Context, d *pinnedServiceDirectory, digest string, plan *nativeUpdatePreparation, execution nativeUpdateExecution) (nativeUpdateHistoricalFenceIntent, []byte, error) {
	var intent nativeUpdateHistoricalFenceIntent
	raw, err := nativeUpdateRead(d, "source-fence-intent.json", &intent)
	if err != nil {
		return intent, nil, err
	}
	fence := intent.Fence
	member, found := nativeUpdateArchiveMember(plan.Source.Archive, qualificationPackageCLIPath)
	if !found || execution.SourceExecutableFence != nativeHistoricalExecutionFence || intent.Schema != "syswarden-native-update-source-fence/v1" || intent.ExecutionSHA256 != digest || intent.Coordinator.Executable.SHA256 != execution.CandidateCLISHA256 || fence.Schema != "syswarden-native-executable-fence/v1" || fence.Contract != nativeHistoricalExecutionFence || fence.Path != qualificationPackageCLIPath || fence.Original.SHA256 != member.SHA256 || fence.Original.Identity.Size != member.Size || int64(fence.Original.Identity.Mode&07777) != member.Mode || fence.FencedMode != fence.Original.Identity.Mode&^0111 {
		return intent, nil, errors.New("historical source fence intent differs from authenticated original execution")
	}
	if err := requireAPKCoordinatorAbsent(ctx, intent.Coordinator.PID); err != nil {
		return intent, nil, err
	}
	var approval nativeUpdateApproval
	if _, err := nativeUpdateRead(d, "execution-approval.json", &approval); err != nil {
		return intent, nil, err
	}
	if approval != (nativeUpdateApproval{"syswarden-native-update-approval/v1", digest, "explicit-native-payload-execution"}) {
		return intent, nil, errors.New("historical source fence has no exact original execution approval")
	}
	if err := nativeUpdateHistoricalUnattempted(d); err != nil {
		return intent, nil, err
	}
	return intent, raw, nil
}

func nativeUpdateHistoricalResourceNames() []string {
	return []string{"execution-plan.json", "execution-approval.json", "source-fence-intent.json", "source-fenced.json", nativeUpdateHelper, "armed.json", nativeUpdateSocket, "source-restoration-approval.json", "source-restored.json", "source-restoration-closed.json"}
}

func nativeUpdateHistoricalInventory(d *pinnedServiceDirectory) error {
	allowed := map[string]bool{}
	for _, name := range nativeUpdateHistoricalResourceNames() {
		allowed[name] = true
	}
	file, err := d.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := file.Readdirnames(-1)
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return err
	}
	if len(names) > len(allowed) {
		return errors.New("historical recovery custody contains unexpected records")
	}
	for _, name := range names {
		if !allowed[name] || filepath.Base(name) != name {
			return errors.New("historical recovery preserves unrecognized custody")
		}
	}
	return nil
}
