//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"syswarden-cli/pkg/cronstate"
)

type apkHistoricalWriterKey struct{}

type apkHistoricalWriter struct {
	host        string
	original    nativeActivationRuntimeFile
	coordinator apkNativeProcess
	cron        *nativeCronWriterCustody
}

func apkCandidateCronWriter(inventory []apkTransitionMember) (bool, error) {
	found := false
	for _, member := range inventory {
		if member.Path != nativeCronWriterPath {
			continue
		}
		if found || member.Directory || member.Mode != 0600 || member.Size != int64(len(nativeCronWriterContent)) || member.SHA256 != apkTransitionDigest([]byte(nativeCronWriterContent)) {
			return false, errors.New("APK candidate scheduling lock differs from the private signed contract")
		}
		found = true
	}
	return found, nil
}

func apkOriginalCronWriterAbsent(snapshot []apkTransitionHostEntry, name, version string) error {
	var database []byte
	for _, entry := range snapshot {
		if entry.Path == "lib/apk/db/installed" {
			if database != nil || entry.Absent {
				return errors.New("APK original database witness is ambiguous")
			}
			database = entry.Content
		}
	}
	if len(database) == 0 {
		return errors.New("APK original database witness is absent")
	}
	records, err := parseAPKLauncherRegistrations(database)
	if err != nil {
		return err
	}
	selected, count := apkLauncherRegistration{}, 0
	for name, record := range records {
		if _, found := record.entries[nativeCronWriterPath]; found {
			return errors.New("APK source database owns a missing scheduling lock")
		}
		if validNativeProductPackageName(name) {
			selected = record
			count++
		}
	}
	observed, err := canonicalInstalledAPKVersionForName(selected.version, selected.name)
	if err != nil || count != 1 || selected.name != name || observed != version || selected.architecture != "x86_64" || !validAPKRetentionChecksum(selected.checksum) || selected.flags != "" && selected.flags != "S" {
		return errors.New("historical APK source registration is not the exact healthy selected identity")
	}
	return nil
}

func inspectAPKHistoricalWriter(ctx context.Context, prepared *verifiedPreparedAPKTransition, original nativeActivationBindingPlan) (*apkHistoricalWriter, error) {
	required, err := apkCandidateCronWriter(prepared.plan.Inventory)
	if err != nil || !required {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Join(prepared.services.hostRoot, nativeCronWriterPath)); err == nil {
		if original.HistoricalSource != nil {
			return nil, errors.New("historical APK source has an unexpected scheduling lock; source exclusion cannot be inferred")
		}
		return nil, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := apkOriginalCronWriterAbsent(prepared.snapshot, prepared.plan.PackageName, prepared.plan.InstalledVersion); err != nil {
		return nil, err
	}
	process, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	candidate, err := apkPreservationCoordinatorRole(original, prepared.capability, process)
	if err != nil || !candidate {
		return nil, errors.Join(errors.New("historical APK migration requires the exact external candidate coordinator"), err)
	}
	return &apkHistoricalWriter{host: prepared.services.hostRoot, original: original.Installed.CLI, coordinator: process}, nil
}

func (writer *apkHistoricalWriter) Revalidate(replaced bool) error {
	if writer == nil {
		return errors.New("historical APK scheduling custody is absent")
	}
	if writer.cron != nil {
		return writer.cron.Revalidate(replaced)
	}
	if replaced {
		return errors.New("historical APK payload replacement preceded executable exclusion")
	}
	if _, err := os.Lstat(filepath.Join(writer.host, nativeCronWriterPath)); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("historical APK scheduling lock absence changed"), err)
	}
	root, err := os.OpenRoot(writer.host)
	if err != nil {
		return err
	}
	defer root.Close()
	file, err := root.OpenFile(qualificationPackageCLIPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	actual, readErr := historicalNativeFile(file)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || actual != writer.original {
		return errors.Join(errors.New("historical APK source changed before exclusion"), readErr, closeErr)
	}
	return nil
}
func (writer *apkHistoricalWriter) Close() error {
	if writer == nil || writer.cron == nil {
		return nil
	}
	return writer.cron.Close()
}

type apkHistoricalFenceIntent struct {
	Schema          string                           `json:"schema"`
	ExecutionSHA256 string                           `json:"execution_sha256"`
	HandoffSHA256   string                           `json:"handoff_sha256"`
	Coordinator     apkNativeProcess                 `json:"coordinator"`
	Fence           nativeHistoricalExecutableIntent `json:"fence"`
}

func (boundary *apkInactiveExecutionBoundary) HistoricalSourceContract() string {
	if boundary == nil || boundary.owner == nil || boundary.owner.historical == nil {
		return ""
	}
	return nativeHistoricalExecutionFence
}

func (boundary *apkInactiveExecutionBoundary) FenceHistoricalSource(ctx context.Context, directory *pinnedServiceDirectory, plan apkExecutionPlan, handoff *apkTransitionHandoff) (context.Context, string, error) {
	if boundary.HistoricalSourceContract() == "" {
		if plan.SourceExecutableFence != "" {
			return ctx, "", errors.New("APK historical execution lacks its original source capability")
		}
		return ctx, "", nil
	}
	owner := boundary.owner
	writer := owner.historical
	lease, ok := owner.lease.(*apkCronWriterPolicyLease)
	if !ok || lease.historical != writer || writer.cron != nil || directory == nil || handoff == nil || plan.SourceExecutableFence != nativeHistoricalExecutionFence || handoff.record.PlanSHA256 != owner.executionSHA256 || handoff.record.Coordinator != writer.coordinator {
		return ctx, "", errors.New("APK historical fence requires exact live native and publication custody")
	}
	if err := boundary.Revalidate(ctx); err != nil {
		return ctx, "", err
	}
	if err := handoff.Revalidate(ctx); err != nil {
		return ctx, "", err
	}
	var intentRaw []byte
	executable, err := acquireHistoricalNativeExecutable(ctx, writer.host, qualificationPackageCLIPath, writer.original, func(fence nativeHistoricalExecutableIntent) error {
		var err error
		intentRaw, err = apkExecutionJSON(apkHistoricalFenceIntent{"syswarden-apk-source-fence-intent/v1", owner.executionSHA256, handoff.digest, writer.coordinator, fence})
		if err != nil {
			return err
		}
		return writeAPKTransitionBytes(directory, "source-fence-intent.json", intentRaw)
	})
	if err != nil {
		return ctx, "", err
	}
	writer.cron = &nativeCronWriterCustody{historical: executable, acquire: func() (nativeCronWriterLease, error) {
		return cronstate.AcquireWriterLease(writer.host, os.Geteuid(), os.Getegid())
	}}
	fenced, err := apkExecutionJSON(nativeUpdateHistoricalFenced{"syswarden-apk-source-fenced/v1", owner.executionSHA256, apkTransitionDigest(intentRaw), executable.fenced})
	if err != nil {
		return ctx, "", err
	}
	if err := writeAPKTransitionBytes(directory, "source-fenced.json", fenced); err != nil {
		return ctx, "", err
	}
	return withHistoricalNativeObservation(ctx, executable), apkTransitionDigest(fenced), nil
}

func validateAPKHistoricalFenceRecords(plan apkExecutionPlan, effects nativeActivationBindingPlan, handoff apkNativeHandoffRecord, fencedSHA string, intentRaw, fencedRaw []byte) error {
	if plan.SourceExecutableFence == "" {
		if fencedSHA != "" || len(intentRaw) != 0 || len(fencedRaw) != 0 {
			return errors.New("ordinary APK execution contains historical fence evidence")
		}
		return nil
	}
	if plan.SourceExecutableFence != nativeHistoricalExecutionFence || !validSHA256(fencedSHA) || apkTransitionDigest(fencedRaw) != fencedSHA {
		return errors.New("APK historical fence is outside the exact execution contract")
	}
	var intent apkHistoricalFenceIntent
	var fenced nativeUpdateHistoricalFenced
	if decodeAPKTransitionJSON(intentRaw, &intent) != nil || decodeAPKTransitionJSON(fencedRaw, &fenced) != nil || intent.Schema != "syswarden-apk-source-fence-intent/v1" || fenced.Schema != "syswarden-apk-source-fenced/v1" || intent.ExecutionSHA256 != handoff.PlanSHA256 || fenced.ExecutionSHA256 != handoff.PlanSHA256 || intent.Coordinator != handoff.Coordinator || fenced.IntentSHA256 != apkTransitionDigest(intentRaw) || intent.Fence.Schema != "syswarden-native-executable-fence/v1" || intent.Fence.Contract != nativeHistoricalExecutionFence || intent.Fence.Path != qualificationPackageCLIPath || intent.Fence.Original != effects.Installed.CLI || intent.Fence.FencedMode != effects.Installed.CLI.Identity.Mode&^0111 {
		return errors.New("APK historical source fence is not bound to original installed evidence")
	}
	raw, err := apkExecutionJSON(handoff)
	if err != nil || intent.HandoffSHA256 != apkTransitionDigest(raw) {
		return errors.New("APK historical source fence handoff changed")
	}
	normalized := fenced.Executable
	if normalized.Identity.Mode != intent.Fence.FencedMode {
		return errors.New("APK historical execute fence was not positively witnessed")
	}
	normalized.Identity.Mode = effects.Installed.CLI.Identity.Mode
	normalized.Identity.ChangedSec = effects.Installed.CLI.Identity.ChangedSec
	normalized.Identity.ChangedNS = effects.Installed.CLI.Identity.ChangedNS
	if normalized != effects.Installed.CLI {
		return errors.New("APK historical fence changed unrelated source bytes or identity")
	}
	return nil
}

// Positive native closure consumers retain this hash chain as well as the
// ordinary package/hook proof. The original source is never reconstructed from
// the candidate or from a later live package installation.
func validateAPKHistoricalFenceFromPlan(plan apkExecutionPlan, handoff apkNativeHandoffRecord, read func(string, int64) ([]byte, error)) error {
	raw, err := read("completed.json", 4096)
	if err != nil {
		return err
	}
	handoffRaw, err := apkExecutionJSON(handoff)
	if err != nil {
		return err
	}
	var completed apkExecutionEvent
	if decodeAPKTransitionJSON(raw, &completed) != nil || completed.Schema != apkExecutionSchema || completed.State != "completed" || completed.PlanSHA256 != handoff.PlanSHA256 || completed.NativeHandoffSHA256 != apkTransitionDigest(handoffRaw) || completed.Failure != "" || completed.ProductAccepted {
		return errors.New("APK historical completion binding is invalid")
	}
	if plan.SourceExecutableFence == "" {
		if completed.SourceFenceSHA256 != "" {
			return errors.New("ordinary APK completion contains an executable fence")
		}
		for _, name := range []string{"source-fence-intent.json", "source-fenced.json"} {
			if _, err := read(name, 16384); !errors.Is(err, os.ErrNotExist) {
				return errors.New("ordinary APK completion has unexpected historical source evidence")
			}
		}
		return nil
	}
	original, err := apkHistoricalOriginalCLI(plan)
	if err != nil {
		return err
	}
	intent, err := read("source-fence-intent.json", 16384)
	if err != nil {
		return err
	}
	fenced, err := read("source-fenced.json", 16384)
	if err != nil {
		return err
	}
	effects := nativeActivationBindingPlan{Installed: nativeActivationRuntimeSnapshot{CLI: original}}
	return validateAPKHistoricalFenceRecords(plan, effects, handoff, completed.SourceFenceSHA256, intent, fenced)
}

func apkHistoricalOriginalCLI(plan apkExecutionPlan) (nativeActivationRuntimeFile, error) {
	var original nativeActivationRuntimeFile
	payload, err := apkExecutionJSON(plan.OriginalPayload)
	if err != nil || plan.OriginalPayload == nil || apkTransitionDigest(payload) != plan.OriginalPayloadSHA256 {
		return original, errors.New("APK historical original payload proof changed")
	}
	if _, err := apkOriginalExpected(plan.OriginalPayload); err != nil {
		return original, err
	}
	for _, entry := range plan.OriginalPayload.Files {
		if entry.Path == "bin/syswarden-cli" {
			if original.SHA256 != "" {
				return original, errors.New("APK historical source CLI evidence is duplicated")
			}
			original = nativeActivationRuntimeFile{entry.Identity, entry.SHA256}
		}
	}
	if !validSHA256(original.SHA256) || original.Identity.Mode != syscall.S_IFREG|0750 || original.Identity.Links != 1 || original.Identity.UID != 0 || original.Identity.GID != 0 {
		return original, errors.New("APK historical source CLI evidence is absent or unsafe")
	}
	return original, nil
}
