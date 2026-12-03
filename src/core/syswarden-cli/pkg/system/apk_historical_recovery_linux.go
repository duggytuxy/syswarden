//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkHistoricalRestorationAction = "restore-exact-original-apk-source-before-any-native-dispatch"

type apkHistoricalRestorationReview struct {
	Schema             string                           `json:"schema"`
	ExecutionSHA256    string                           `json:"execution_sha256"`
	PreparationSHA256  string                           `json:"preparation_sha256"`
	Action             string                           `json:"action"`
	Original           nativeActivationRuntimeFile      `json:"original"`
	Evidence           map[string]string                `json:"evidence"`
	EvidenceIdentities map[string]apkTransitionIdentity `json:"evidence_identities,omitempty"`
}
type apkHistoricalRestored struct {
	Schema          string                      `json:"schema"`
	ExecutionSHA256 string                      `json:"execution_sha256"`
	ApprovalSHA256  string                      `json:"approval_sha256"`
	Original        nativeActivationRuntimeFile `json:"original"`
	Restored        nativeActivationRuntimeFile `json:"restored"`
}

func apkHistoricalUnattempted(directory *pinnedServiceDirectory) error {
	for _, name := range []string{"native-started.json", "native-child.json", "native-result.json", "native-output.txt", "native-hook-pre-commit.json", "native-hook-pre-upgrade.json", "native-hook-post-upgrade.json", "native-hook-post-commit.json", "native-post-commit-database.txt", "observed.json", "completed.json", "resources-closed.json", "unresolved.json", "post-attestation.json", "observed-host-snapshot.json", "launcher-custody.json", "launcher-target-observation.json", "launcher-created-cli.json", "launcher-created-tui.json", "intent-launcher-created-cli.json", "intent-launcher-created-tui.json", "terminal-finalizing.json", "terminal-finalized.json", "terminal-closed.json"} {
		if _, err := directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("APK source restoration refuses any attempted native or launcher effect"), err)
		}
	}
	return nil
}

// Recorded gate retirement permits only the same original inode or its exact
// quarantine. A read-only recovery review never repairs names or creates intent.
func inspectAPKHistoricalGate(directory, journal *pinnedServiceDirectory, name string, expected apkTransitionHostEntry, mode os.FileMode, recordName string) error {
	raw, err := readAPKTransitionBytes(journal, recordName, 16384)
	if errors.Is(err, os.ErrNotExist) {
		actual, err := readAPKNativeHookMode(directory.root, name, mode)
		if err != nil || !reflect.DeepEqual(actual, expected) {
			return errors.Join(errors.New("historical APK gate differs from original handoff"), err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	var intent apkTerminalGateRetirement
	parent, err := directory.file.Stat()
	if err != nil {
		return err
	}
	identity, err := apkLauncherIdentity(parent)
	if err != nil {
		return err
	}
	if decodeAPKTransitionJSON(raw, &intent) != nil || intent.Schema != apkExecutionSchema || intent.Name != name || !reflect.DeepEqual(intent.Original, expected) || !safeAssetName(intent.Quarantine) || !strings.HasPrefix(intent.Quarantine, ".syswarden-apk-retired-") || len(intent.Quarantine) > 128 || !apkLauncherSameParent(intent.Parent, identity) {
		return errors.New("historical APK gate retirement intent is not exact")
	}
	live, liveErr := readAPKNativeHookMode(directory.root, name, mode)
	moved, movedErr := readAPKNativeHookMode(directory.root, intent.Quarantine, mode)
	if errors.Is(liveErr, os.ErrNotExist) && errors.Is(movedErr, os.ErrNotExist) {
		return nil
	}
	if liveErr == nil && reflect.DeepEqual(live, expected) && errors.Is(movedErr, os.ErrNotExist) {
		return nil
	}
	moved.Path = expected.Path
	if errors.Is(liveErr, os.ErrNotExist) && movedErr == nil && sameAPKLauncherMovedIdentity(expected.Identity, moved.Identity) && reflect.DeepEqual(moved.Content, expected.Content) && moved.Absent == expected.Absent && moved.LinkTarget == expected.LinkTarget {
		return nil
	}
	return errors.New("historical APK recovery preserves substituted or competing gates")
}

func recoverAPKHistoricalSource(ctx context.Context, digest, approvalSHA string, keys map[string]ed25519.PublicKey, attest installedVersionAttestor, services apkTransitionServices, custody apkInactiveCustodyServices, active bool) (review []byte, handled bool, result error) {
	if ctx == nil || !validSHA256(digest) || approvalSHA != "" && !validSHA256(approvalSHA) {
		return nil, true, errors.New("APK source recovery requires exact execution and separate review")
	}
	directory, err := openExistingPinnedServiceDirectory(filepath.Join(services.root, "execution-"+digest))
	if err != nil {
		return nil, true, err
	}
	committed := false
	defer func() { result = errors.Join(result, closeAPKRecoveryObserver(directory, committed)) }()
	planRaw, err := readAPKTransitionBytes(directory, "execution-plan.json", 1<<20)
	if err != nil {
		return nil, true, err
	}
	var plan apkExecutionPlan
	if decodeAPKTransitionJSON(planRaw, &plan) != nil || apkTransitionDigest(planRaw) != digest || plan.Schema != apkExecutionSchema || plan.ProductAccepted {
		return nil, true, errors.New("APK source recovery execution is not exact")
	}
	if plan.SourceExecutableFence == "" {
		return nil, false, nil
	}
	if _, err := directory.root.Lstat("native-started.json"); err == nil {
		return nil, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, true, err
	}
	if plan.SourceExecutableFence != nativeHistoricalExecutionFence || plan.RuntimeActivationPending != active {
		return nil, true, errors.New("APK source recovery mode or exclusion contract differs")
	}
	if err := apkHistoricalUnattempted(directory); err != nil {
		return nil, true, err
	}
	if _, err := directory.root.Lstat("source-restoration-closed.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, true, errors.Join(errors.New("APK source restoration is already closed or ambiguous"), err)
	}
	journal, err := captureAPKRecoveryJournal(ctx, directory, true)
	if err != nil {
		return nil, true, err
	}
	defer func() { result = errors.Join(result, journal.Close()) }()
	resourcesClosed := false
	prepared, err := openRetainedAPKTransition(ctx, plan.PreparationSHA256, keys, attest, services, false)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, prepared.Close())
		}
	}()
	journal.parent = func() error {
		if prepared.closed || !prepared.locked {
			return errors.New("APK recovery lost its preparation lock")
		}
		return attestRetainedDirectoryParent(services.root, prepared.parent, false)
	}
	effectsRaw, err := apkTerminalEffectReader(prepared)()
	if err != nil {
		return nil, true, err
	}
	effects, err := verifyAPKTerminalEffectPlan(effectsRaw, prepared)
	if err != nil {
		return nil, true, err
	}
	if !effects.RuntimePolicy.preservation() || effects.RuntimePolicy.activePreservation() != active || plan.EffectPlanSHA256 != prepared.plan.EffectPlanSHA256 || plan.CandidateSHA256 != prepared.plan.Artifact.SHA256 || plan.CandidateCLISHA256 != prepared.plan.CandidateCLISHA256 || plan.CandidateCapabilitySHA256 != prepared.plan.CandidateCapabilitySHA256 {
		return nil, true, errors.New("APK source recovery differs from authenticated retained preparation")
	}
	if present, err := apkCandidateCronWriter(prepared.plan.Inventory); err != nil || !present {
		return nil, true, errors.Join(errors.New("APK source recovery candidate lacks the exact scheduling lock"), err)
	}
	if err := apkOriginalCronWriterAbsent(prepared.snapshot, prepared.plan.PackageName, prepared.plan.InstalledVersion); err != nil {
		return nil, true, err
	}
	executionApprovalRaw, err := readAPKTransitionBytes(directory, "execution-approval.json", 4096)
	if err != nil {
		return nil, true, err
	}
	var executionApproval apkExecutionApproval
	if decodeAPKTransitionJSON(executionApprovalRaw, &executionApproval) != nil || executionApproval != (apkExecutionApproval{apkExecutionSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256}) {
		return nil, true, errors.New("APK source recovery lacks original execution approval")
	}
	handoffRaw, err := readAPKTransitionBytes(directory, "native-handoff.json", 16384)
	if err != nil {
		return nil, true, err
	}
	var handoff apkNativeHandoffRecord
	if decodeAPKTransitionJSON(handoffRaw, &handoff) != nil || !validAPKNativeHandoffRecord(handoff) || handoff.PlanSHA256 != digest || handoff.ApprovalSHA256 != apkTransitionDigest(executionApprovalRaw) {
		return nil, true, errors.New("APK source recovery handoff changed")
	}
	if err := verifyAPKRecoveryPreCommitObligation(plan, handoff); err != nil {
		return nil, true, err
	}
	if err := validateAPKOptionalGatePublication(directory, digest, plan, executionApprovalRaw); err != nil {
		return nil, true, err
	}
	body, err := apkTransitionGateBytes(digest)
	if err != nil {
		return nil, true, err
	}
	if !bytes.Equal(handoff.Hook.Content, body) || !bytes.Equal(handoff.Active.Content, body) {
		return nil, true, errors.New("APK source recovery gates differ from compiled handoff")
	}
	gateRaw, err := readAPKTransitionBytes(directory, "native-gate-intent.json", 4096)
	if err != nil {
		return nil, true, err
	}
	var gate struct {
		PlanSHA256 string `json:"plan_sha256"`
		BodySHA256 string `json:"body_sha256"`
	}
	if decodeAPKTransitionJSON(gateRaw, &gate) != nil || gate.PlanSHA256 != digest || gate.BodySHA256 != apkTransitionDigest(body) {
		return nil, true, errors.New("APK source recovery gate intent changed")
	}
	helper, err := openAPKExecutionHelper(directory, plan.CandidateCLISHA256)
	if err != nil {
		return nil, true, err
	}
	helperInfo, statErr := helper.Stat()
	closeErr := helper.Close()
	if statErr != nil || closeErr != nil {
		return nil, true, errors.Join(statErr, closeErr)
	}
	if handoff.Helper != (nativeActivationRuntimeFile{apkTransitionStat(helperInfo.Sys().(*syscall.Stat_t)), plan.CandidateCLISHA256}) {
		return nil, true, errors.New("APK source recovery helper identity differs from original handoff")
	}
	if candidate, err := apkPreservationCoordinatorRole(effects, prepared.capability, handoff.Coordinator); err != nil || !candidate {
		return nil, true, errors.Join(errors.New("APK source recovery original coordinator was not the authenticated candidate"), err)
	}
	if err := requireAPKCoordinatorAbsent(ctx, handoff.Coordinator.PID); err != nil {
		return nil, true, err
	}
	intentRaw, err := readAPKTransitionBytes(directory, "source-fence-intent.json", 16384)
	if err != nil {
		return nil, true, err
	}
	var intent apkHistoricalFenceIntent
	if decodeAPKTransitionJSON(intentRaw, &intent) != nil || intent.Schema != "syswarden-apk-source-fence-intent/v1" || intent.ExecutionSHA256 != digest || intent.HandoffSHA256 != apkTransitionDigest(handoffRaw) || intent.Coordinator != handoff.Coordinator || intent.Fence.Schema != "syswarden-native-executable-fence/v1" || intent.Fence.Contract != nativeHistoricalExecutionFence || intent.Fence.Path != qualificationPackageCLIPath || intent.Fence.Original != effects.Installed.CLI || intent.Fence.FencedMode != effects.Installed.CLI.Identity.Mode&^0111 {
		return nil, true, errors.New("APK source recovery intent differs from the exact original inode")
	}
	original, err := apkHistoricalOriginalCLI(plan)
	if err != nil || original != effects.Installed.CLI {
		return nil, true, errors.Join(errors.New("APK source recovery original payload differs from reviewed effects"), err)
	}
	if err := validateAPKHistoricalUnattemptedEvents(directory, digest, apkTransitionDigest(executionApprovalRaw), apkTransitionDigest(handoffRaw), plan, original); err != nil {
		return nil, true, err
	}
	executable, err := openNativeHistoricalRestorationAt(ctx, services.hostRoot, intent.Fence)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, executable.Close())
		}
	}()
	ctx = withHistoricalNativeObservation(ctx, executable)
	currentProcess, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, true, err
	}
	if candidate, err := apkPreservationCoordinatorRole(effects, prepared.capability, currentProcess); err != nil || !candidate {
		return nil, true, errors.Join(errors.New("APK source recovery requires an authenticated external candidate"), err)
	}
	database, err := openAPKDatabaseLock(ctx, services.hostRoot, plan.DatabaseLock, true)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, database.Close())
		}
	}()
	ctx = withAPKHistoricalSource(ctx, prepared.candidate.historicalSource)
	source, err := custody.source(ctx, effects, prepared.capability)
	if err != nil {
		return nil, true, err
	}
	writer := &apkHistoricalWriter{host: services.hostRoot, original: effects.Installed.CLI, coordinator: currentProcess, cron: &nativeCronWriterCustody{historical: executable, acquire: func() (nativeCronWriterLease, error) {
		return nil, errors.New("source restoration never admits candidate payload")
	}}}
	lease, err := custody.hold(context.WithValue(ctx, apkHistoricalWriterKey{}, writer), effects.RuntimePolicy)
	if err != nil {
		return nil, true, err
	}
	owner := &apkInactiveCustody{preparationSHA256: prepared.digest, executionSHA256: digest, effectSHA256: plan.EffectPlanSHA256, original: effects, candidate: prepared.capability, lease: lease, observe: custody.observe, source: source, installed: custody.installed}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, owner.Close())
		}
	}()
	originals, err := reopenAPKOriginalPayloadAt(ctx, services.hostRoot, filepath.Join(services.root, "execution-"+digest), plan.OriginalPayload, plan.OriginalPayloadSHA256)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, originals.Close())
		}
	}()
	hooks, err := openExistingPinnedServiceDirectory(filepath.Join(services.hostRoot, apkTransitionGateDirectory))
	if err != nil {
		return nil, true, err
	}
	defer func() {
		if !resourcesClosed {
			result = errors.Join(result, closeAPKExecutionDirectory(hooks))
		}
	}()
	liveCheck := func() error {
		if err := errors.Join(ctx.Err(), executable.Validate(false), apkHistoricalUnattempted(directory), requireAPKCoordinatorAbsent(ctx, handoff.Coordinator.PID), database.Revalidate(ctx), owner.Revalidate(ctx, false), originals.RevalidateSource(ctx), originals.RevalidateRetained(ctx)); err != nil {
			return err
		}
		installed, err := attest(ctx, prepared.candidate.target, prepared.candidate.uid)
		if err != nil || installed.version != prepared.plan.InstalledVersion || installed.cliSHA256 != prepared.plan.InstalledCLISHA256 {
			return errors.Join(errors.New("APK source registration changed before restoration"), err)
		}
		snapshot, err := captureAPKTransitionHost(ctx, services.hostRoot)
		if err != nil || !reflect.DeepEqual(snapshot, prepared.snapshot) {
			return errors.Join(errors.New("APK source or administrator configuration changed before restoration"), err)
		}
		process, err := observeAPKNativeProcess(ctx, os.Getpid())
		if err != nil || process != currentProcess {
			return errors.Join(errors.New("APK restoration coordinator identity changed"), err)
		}
		return errors.Join(inspectAPKHistoricalGate(prepared.parent, directory, "active-hook", handoff.Active, 0700, "source-retire-dispatcher.json"), attestAPKHistoricalRecoveryHooks(ctx, services.hostRoot, hooks, directory, plan, handoff))
	}
	check := func() error {
		if err := journal.Revalidate(ctx); err != nil {
			return err
		}
		if err := liveCheck(); err != nil {
			return err
		}
		return journal.RevalidateNames(ctx)
	}
	closeResources := func() error {
		if resourcesClosed {
			return nil
		}
		resourcesClosed = true
		return errors.Join(closeAPKExecutionDirectory(hooks), originals.Close(), owner.Close(), database.Close(), executable.Close(), journal.Close(), prepared.Close())
	}

	if err := check(); err != nil {
		return nil, true, err
	}
	evidence := journal.original
	if raw, err := readAPKTransitionBytes(directory, "source-fenced.json", 16384); err == nil {
		if err := validateAPKHistoricalFenceRecords(plan, effects, handoff, apkTransitionDigest(raw), intentRaw, raw); err != nil {
			return nil, true, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, true, err
	}
	review, err = apkExecutionJSON(apkHistoricalRestorationReview{"syswarden-apk-source-restoration-review/v1", digest, prepared.digest, apkHistoricalRestorationAction, effects.Installed.CLI, evidence, journal.EvidenceIdentities()})
	if err != nil {
		return nil, true, err
	}
	if err := check(); err != nil {
		return nil, true, err
	}
	if approvalSHA == "" {
		return review, true, nil
	}
	if apkTransitionDigest(review) != approvalSHA {
		return nil, true, errors.New("APK source restoration requires a fresh exact recovery review")
	}
	if err := writeAPKTerminalExact(directory, "source-restoration-approval.json", review); err != nil {
		return nil, true, err
	}
	if err := journal.Admit(ctx, "source-restoration-approval.json", review); err != nil {
		return nil, true, err
	}
	if err := check(); err != nil {
		return nil, true, err
	}
	if err := executable.restoreOriginalPermissions(); err != nil {
		return nil, true, err
	}
	if err := check(); err != nil {
		return nil, true, err
	}
	restoredRaw, err := apkExecutionJSON(apkHistoricalRestored{"syswarden-apk-source-restored/v1", digest, approvalSHA, executable.original, executable.fenced})
	if err != nil {
		return nil, true, err
	}
	if err := writeAPKTerminalExact(directory, "source-restored.json", restoredRaw); err != nil {
		return nil, true, err
	}
	if err := journal.Admit(ctx, "source-restored.json", restoredRaw); err != nil {
		return nil, true, err
	}
	for _, gate := range []struct {
		directory *pinnedServiceDirectory
		name      string
		expected  apkTransitionHostEntry
		mode      os.FileMode
		record    string
	}{{prepared.parent, "active-hook", handoff.Active, 0700, "source-retire-dispatcher.json"}, {hooks, apkTransitionGateName, handoff.Hook, 0755, "source-retire-gate.json"}} {
		if err := check(); err != nil {
			return nil, true, err
		}
		if err := retireAPKTerminalGateGuarded(ctx, gate.directory, directory, gate.name, gate.expected, gate.mode, gate.record, unix.Renameat2, func(name string, raw []byte) error {
			if err := journal.Admit(ctx, name, raw); err != nil {
				return err
			}
			return check()
		}); err != nil {
			return nil, true, err
		}
		raw, err := readAPKTransitionBytes(directory, gate.record, 16384)
		if err != nil {
			return nil, true, err
		}
		if err := liveCheck(); err != nil {
			return nil, true, err
		}
		if err := journal.Admit(ctx, gate.record, raw); err != nil {
			return nil, true, err
		}
	}
	if err := check(); err != nil {
		return nil, true, err
	}
	closureEvidence := make(map[string]string, len(evidence)+4)
	for name, digest := range evidence {
		closureEvidence[name] = digest
	}
	for _, name := range []string{"source-restoration-approval.json", "source-restored.json", "source-retire-dispatcher.json", "source-retire-gate.json"} {
		raw, err := readAPKTransitionBytes(directory, name, 16384)
		if err != nil {
			return nil, true, err
		}
		closureEvidence[name] = apkTransitionDigest(raw)
	}
	closed, err := apkExecutionJSON(nativeUpdateSourceRestorationClosed{"syswarden-apk-source-restoration-closed/v1", digest, apkHistoricalRestorationAction, closureEvidence})
	if err != nil {
		return nil, true, err
	}
	// Keep source execution and policy custody until closure is durable.
	if err := check(); err != nil {
		return nil, true, err
	}
	closureCheck := func() error {
		return errors.Join(check(), requireAPKRecoveryGateAbsence(prepared.parent, directory, "active-hook", "source-retire-dispatcher.json"), requireAPKRecoveryGateAbsence(hooks, directory, apkTransitionGateName, "source-retire-gate.json"))
	}
	if err := completeAPKRecoveryClosure(ctx, journal, "source-restoration-closed.json", closed, closureCheck, closeResources); err != nil {
		return nil, true, err
	}
	committed = true
	return review, true, nil
}

// Optional records still have exact semantics. Merely hashing an unknown event
// does not prove that execution stopped before dispatch.
func validateAPKHistoricalUnattemptedEvents(directory *pinnedServiceDirectory, digest, approvalSHA, handoffSHA string, plan apkExecutionPlan, original nativeActivationRuntimeFile) error {
	fencedSHA := ""
	if raw, err := readAPKTransitionBytes(directory, "source-fenced.json", 16384); err == nil {
		intent, err := readAPKTransitionBytes(directory, "source-fence-intent.json", 16384)
		if err != nil {
			return err
		}
		handoffRaw, err := readAPKTransitionBytes(directory, "native-handoff.json", 16384)
		if err != nil || apkTransitionDigest(handoffRaw) != handoffSHA {
			return errors.Join(errors.New("APK unattempted source handoff differs"), err)
		}
		var handoff apkNativeHandoffRecord
		if err := decodeAPKTransitionJSON(handoffRaw, &handoff); err != nil {
			return err
		}
		fencedSHA = apkTransitionDigest(raw)
		effects := nativeActivationBindingPlan{Installed: nativeActivationRuntimeSnapshot{CLI: original}}
		if err := validateAPKHistoricalFenceRecords(plan, effects, handoff, fencedSHA, intent, raw); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, state := range []string{"armed", "pre-dispatch-refused"} {
		raw, err := readAPKTransitionBytes(directory, state+".json", 16384)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var event apkExecutionEvent
		if decodeAPKTransitionJSON(raw, &event) != nil || event.Schema != apkExecutionSchema || event.State != state || event.PlanSHA256 != digest || event.ApprovalSHA256 != approvalSHA || event.LauncherReceiptSHA256 != "" || event.ObservationSHA256 != "" || event.ProductAccepted {
			return errors.New("APK source restoration has an invalid pre-dispatch event")
		}
		if state == "armed" {
			if !validSHA256(fencedSHA) || event.SourceFenceSHA256 != fencedSHA || event.NativeHandoffSHA256 != handoffSHA || event.Failure != "" {
				return errors.New("APK armed source fence evidence is incomplete")
			}
		} else if event.SourceFenceSHA256 != "" || event.NativeHandoffSHA256 != "" || event.Failure == "" {
			return errors.New("APK pre-dispatch refusal event is ambiguous")
		}
	}
	return nil
}
