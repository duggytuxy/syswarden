//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"syswarden-cli/config"
)

type nativeUpdateRecovery struct {
	Schema                   string                  `json:"schema"`
	ExecutionSHA256          string                  `json:"execution_sha256"`
	Mode                     string                  `json:"mode"`
	Action                   string                  `json:"action"`
	Observation              nativeUpdateObservation `json:"observation"`
	Evidence                 map[string]string       `json:"evidence"`
	RuntimeActivationPending bool                    `json:"runtime_activation_pending"`
}

// The coordinator supplies a verified execution digest, never native output,
// when directing the operator to the private transaction log.
func nativeUpdateDPKGExitDiagnostic(digest string, exit int) error {
	path := filepath.Join(nativeUpdateRoot, "execution-"+digest, "native-output.log")
	return fmt.Errorf("original dpkg exited with status %d. Inspect the captured output at %s. The update remains incomplete", exit, path)
}

func nativeUpdateTerminalRecords(execution nativeUpdateExecution) ([]string, error) {
	phases, err := nativeUpdatePhases(execution.Format, execution.SourceContract)
	if err != nil {
		return nil, err
	}
	names := []string{"execution-plan.json", "execution-approval.json", "armed.json", "native-started.json", "native-result.json", "observed.json", "resources-closed.json"}
	if execution.SourceExecutableFence != "" {
		names = append(names, "source-fence-intent.json", "source-fenced.json", "native-dispatch-intent.json")
	}
	for _, phase := range phases {
		names = append(names, "native-hook-"+phase+".json")
	}
	return names, nil
}
func inspectNativeUpdatePositive(ctx context.Context, d *pinnedServiceDirectory, digest string, execution nativeUpdateExecution) (nativeUpdateArmed, nativeUpdateNativeResult, map[string]string, error) {
	armed, result, evidence, err := inspectNativeUpdatePositiveRecords(ctx, d, digest, execution)
	if err != nil {
		return armed, result, nil, err
	}
	// Actual apply and recovery still require today's original process absence.
	if err := requireAPKCoordinatorAbsent(ctx, result.Native.PID); err != nil {
		return armed, result, nil, errors.New("original native process is not independently absent")
	}
	return armed, result, evidence, ctx.Err()
}

// Records are shared with closed historical-origin inspection. That caller
// proves terminal resource closure first and never uses history as execution
// authority. There is no caller-controlled option to skip live supervision.
func inspectNativeUpdatePositiveRecords(ctx context.Context, d *pinnedServiceDirectory, digest string, execution nativeUpdateExecution) (nativeUpdateArmed, nativeUpdateNativeResult, map[string]string, error) {
	var armed nativeUpdateArmed
	var result nativeUpdateNativeResult
	evidence := map[string]string{}
	read := func(name string, value any) error {
		raw, err := nativeUpdateRead(d, name, value)
		if err == nil {
			evidence[name] = apkTransitionDigest(raw)
		}
		return err
	}
	if execution.SourceContract == nativeUpdateDEBPostInvokeSource {
		if _, err := d.root.Lstat("native-hook-post-remove.json"); !errors.Is(err, os.ErrNotExist) {
			return armed, result, nil, errors.New("Debian post-invoke source has unexpected post-remove evidence")
		}
	}
	if err := read("armed.json", &armed); err != nil {
		return armed, result, nil, err
	}
	if armed.Schema != nativeUpdateHandoffSchema || armed.ExecutionSHA256 != digest || !validSHA256(armed.ApprovalSHA256) || armed.Coordinator.PID <= 1 || armed.Coordinator.Start == 0 || armed.Helper.SHA256 != execution.CandidateCLISHA256 {
		return armed, result, nil, errors.New("native terminal armed evidence is incomplete")
	}
	if execution.SourceExecutableFence != "" {
		var intent nativeUpdateHistoricalFenceIntent
		var fenced nativeUpdateHistoricalFenced
		var dispatch nativeUpdateDispatchIntent
		if err := read("source-fence-intent.json", &intent); err != nil {
			return armed, result, nil, err
		}
		if err := read("source-fenced.json", &fenced); err != nil {
			return armed, result, nil, err
		}
		if err := read("native-dispatch-intent.json", &dispatch); err != nil {
			return armed, result, nil, err
		}
		actual := fenced.Executable
		if actual.Identity.Mode != intent.Fence.FencedMode {
			return armed, result, nil, errors.New("native terminal source fence mode differs")
		}
		actual.Identity.Mode = intent.Fence.Original.Identity.Mode
		actual.Identity.ChangedSec = intent.Fence.Original.Identity.ChangedSec
		actual.Identity.ChangedNS = intent.Fence.Original.Identity.ChangedNS
		if execution.SourceExecutableFence != nativeHistoricalExecutionFence || intent.Schema != "syswarden-native-update-source-fence/v1" || intent.ExecutionSHA256 != digest || intent.Coordinator != armed.Coordinator || intent.Fence.Contract != nativeHistoricalExecutionFence || intent.Fence.Path != qualificationPackageCLIPath || intent.Fence.FencedMode != intent.Fence.Original.Identity.Mode&^0111 || fenced.Schema != "syswarden-native-update-source-fenced/v1" || fenced.ExecutionSHA256 != digest || fenced.IntentSHA256 != evidence["source-fence-intent.json"] || actual != intent.Fence.Original || dispatch != (nativeUpdateDispatchIntent{"syswarden-native-dispatch-intent/v1", digest, evidence["armed.json"]}) {
			return armed, result, nil, errors.New("native terminal historical fence custody differs")
		}
	}
	var approval nativeUpdateApproval
	if err := read("execution-approval.json", &approval); err != nil {
		return armed, result, nil, err
	}
	if approval != (nativeUpdateApproval{"syswarden-native-update-approval/v1", digest, "explicit-native-payload-execution"}) || evidence["execution-approval.json"] != armed.ApprovalSHA256 {
		return armed, result, nil, errors.New("native terminal approval differs")
	}
	helper, err := nativeUpdateHelperIdentity(d, execution.CandidateCLISHA256)
	if err != nil || helper != armed.Helper {
		return armed, result, nil, errors.New("native terminal retained helper differs")
	}
	var started nativeUpdateStarted
	if err := read("native-started.json", &started); err != nil {
		return armed, result, nil, err
	}
	if started.Schema != "syswarden-native-update-started/v1" || started.ExecutionSHA256 != digest || started.Native.PID <= 1 || started.Native.Start == 0 {
		return armed, result, nil, errors.New("native terminal has no causal start evidence")
	}
	if err := read("native-result.json", &result); err != nil {
		return armed, result, nil, err
	}
	if result.Schema != "syswarden-native-update-result/v1" || result.ExecutionSHA256 != digest || result.Native != started.Native {
		return armed, result, nil, errors.New("native terminal requires positive original native completion; replay is refused")
	}
	failedDPKG := execution.Format == packageFormatDEB && !result.Completed && result.ExitCode > 0 && result.ExitCode <= 255
	if !failedDPKG && (!result.Completed || result.ExitCode != 0) {
		if execution.Format == packageFormatDEB && !result.Completed && result.ExitCode == 0 {
			return armed, result, nil, errors.New("original dpkg exited 0 but the coordinator did not verify completion. Consult the original update command diagnostics for the reason. Replay is refused")
		}
		return armed, result, nil, errors.New("native terminal requires positive original native completion; replay is refused")
	}
	output, err := readAPKTransitionBytes(d, "native-output.log", 16<<20)
	if err != nil || apkTransitionDigest(output) != result.OutputSHA256 {
		return armed, result, nil, errors.New("native terminal output differs from the original result")
	}
	if failedDPKG {
		return armed, result, nil, errors.Join(nativeUpdateDPKGExitDiagnostic(digest, result.ExitCode), errors.New("native replay is refused"))
	}
	phases, err := nativeUpdatePhases(execution.Format, execution.SourceContract)
	if err != nil {
		return armed, result, nil, err
	}
	for _, phase := range phases {
		var ack apkNativeHookAcknowledgment
		if err := read("native-hook-"+phase+".json", &ack); err != nil {
			return armed, result, nil, err
		}
		request := apkNativeHookPacket{nativeUpdateHandoffSchema, digest, evidence["armed.json"], phase, "request"}
		if ack.Request != request || ack.Native != result.Native || ack.Helper.Executable != armed.Helper || ack.Helper.PID <= 1 || ack.Helper.Start == 0 || ack.DatabaseSHA256 != "" {
			return armed, result, nil, errors.New("native terminal phase lacks exact original native and helper evidence")
		}
	}
	return armed, result, evidence, ctx.Err()
}
func closeNativeUpdateResources(ctx context.Context, root, d *pinnedServiceDirectory, digest string, armed nativeUpdateArmed) error {
	var nativeResult nativeUpdateNativeResult
	if _, err := nativeUpdateRead(d, "native-result.json", &nativeResult); err != nil {
		return err
	}
	if !nativeResult.Completed || nativeResult.ExitCode != 0 || nativeResult.ExecutionSHA256 != digest {
		return errors.New("native resources cannot close without positive completion")
	}
	if err := requireAPKCoordinatorAbsent(ctx, nativeResult.Native.PID); err != nil {
		return err
	}
	// Removal is restricted to the exact original objects, never an arbitrary
	// socket or similarly named executable. Missing owned nodes are admissible
	// only while finalizing the independently witnessed terminal transaction.
	if _, err := root.root.Lstat("active-hook"); err == nil {
		active, err := readAPKNativeHookMode(root.root, "active-hook", 0700)
		if err != nil || !reflect.DeepEqual(active, armed.Dispatcher) {
			return errors.New("native dispatcher ownership differs; preserve for recovery")
		}
		if err := root.root.Remove("active-hook"); err != nil {
			return err
		}
		if err := root.sync(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info, err := d.root.Lstat(nativeUpdateSocket); err == nil {
		if info.Mode()&os.ModeSocket == 0 || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != armed.Socket {
			return errors.New("native transport ownership differs; preserve for recovery")
		}
		if err := d.root.Remove(nativeUpdateSocket); err != nil {
			return err
		}
		if err := d.sync(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range []struct {
		root *os.Root
		name string
	}{{root.root, "active-hook"}, {d.root, nativeUpdateSocket}} {
		if _, err := entry.root.Lstat(entry.name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("native resource absence could not be established")
		}
	}
	record := nativeUpdateResourcesClosed{"syswarden-native-update-resources-closed/v1", digest, true, true, true}
	if _, err := d.root.Lstat("resources-closed.json"); err == nil {
		var original nativeUpdateResourcesClosed
		if _, err := nativeUpdateRead(d, "resources-closed.json", &original); err != nil {
			return err
		}
		if original != record {
			return errors.New("native resource closure differs")
		}
		return ctx.Err()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nativeUpdateWrite(d, "resources-closed.json", record)
}
func publishNativeUpdateClosure(ctx context.Context, d *pinnedServiceDirectory, digest string, execution nativeUpdateExecution) error {
	_, _, _, err := inspectNativeUpdatePositive(ctx, d, digest, execution)
	if err != nil {
		return err
	}
	var observed nativeUpdateObservation
	if _, err := nativeUpdateRead(d, "observed.json", &observed); err != nil {
		return err
	}
	if err := attestNativeUpdateObservation(execution.Original, observed, execution.Mode, true); err != nil {
		return err
	}
	var resources nativeUpdateResourcesClosed
	if _, err := nativeUpdateRead(d, "resources-closed.json", &resources); err != nil {
		return err
	}
	if resources != (nativeUpdateResourcesClosed{"syswarden-native-update-resources-closed/v1", digest, true, true, true}) {
		return errors.New("native resources are not closed")
	}
	names, err := nativeUpdateTerminalRecords(execution)
	if err != nil {
		return err
	}
	if _, err := d.root.Lstat("recovery-approval.json"); err == nil {
		names = append(names, "recovery-approval.json")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	records := map[string]string{}
	for _, name := range names {
		raw, err := readAPKTransitionBytes(d, name, 16<<20)
		if err != nil {
			return err
		}
		records[name] = apkTransitionDigest(raw)
	}
	if records["execution-plan.json"] != digest {
		return errors.New("native final execution digest changed")
	}
	return nativeUpdateWrite(d, "terminal-closed.json", nativeUpdateTerminalClosed{"syswarden-native-update-closed/v1", digest, execution.Mode, true, records})
}

// RecoverNativeUpdate only finalizes a completed native transaction whose
// original coordinator and manager are independently absent. Interrupted or
// unknown native results retain their exact debt; recovery never replays them.
func RecoverNativeUpdate(ctx context.Context, digest, approvalSHA string, nft func(context.Context) (string, error)) (_ *NativeUpdateReview, result error) {
	if err := config.VerifyAPKRemovalDebt(ctx); err != nil {
		return nil, err
	}
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if nft == nil {
		return nil, errors.New("native recovery observation is unavailable")
	}
	if approvalSHA != "" && !validSHA256(approvalSHA) {
		return nil, errors.New("native recovery approval digest is invalid")
	}
	root, err := openNativeUpdateRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	d, preparation, plan, execution, err := loadNativeUpdateExecution(ctx, digest)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(preparation)) }()
	if _, err := d.root.Lstat("terminal-closed.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("native recovery refuses an already closed or ambiguous execution")
	}
	if execution.SourceExecutableFence != "" {
		if _, err := d.root.Lstat("native-dispatch-intent.json"); errors.Is(err, os.ErrNotExist) {
			return recoverNativeUpdateUnattemptedFence(ctx, root, d, digest, plan, execution, approvalSHA, nft)
		} else if err != nil {
			return nil, err
		}
	}
	armed, _, evidence, err := inspectNativeUpdatePositive(ctx, d, digest, execution)
	if err != nil {
		return nil, err
	}
	if err := requireAPKCoordinatorAbsent(ctx, armed.Coordinator.PID); err != nil {
		return nil, err
	}
	sourceCLI, _ := nativeUpdateArchiveMember(plan.Source.Archive, qualificationPackageCLIPath)
	if cooperativeDEBCoordinator(execution) {
		source, err := readDEBSourcePayload(preparation, execution.Original.SourcePayloadSHA256)
		if err != nil || source.SHA256 != sourceCLI.SHA256 || source.Identity.Size != sourceCLI.Size || int64(source.Identity.Mode&07777) != sourceCLI.Mode ||
			(sameDEBInode(armed.Coordinator.Executable.Identity, source.Identity) && armed.Coordinator.Executable != source) {
			return nil, errors.Join(errors.New("native recovery requires the installed DEB CLI bound to the authenticated source"), err)
		}
	}
	if armed.Coordinator.Executable.SHA256 != sourceCLI.SHA256 && armed.Coordinator.Executable.SHA256 != execution.CandidateCLISHA256 {
		return nil, errors.New("native recovery coordinator was not authenticated source or candidate")
	}
	monitor, err := holdNativeUpdateMonitor(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, monitor.Close()) }()
	if err := monitor.holdCronWriter(plan, true); err != nil {
		return nil, err
	}
	if err := monitor.watchRemovalAdmission(ctx, plan, false); err != nil {
		return nil, err
	}
	if err := monitor.holdDEBSharedParents(plan, "/"); err != nil {
		return nil, err
	}
	if err := monitor.watchServiceDefinitions(ctx, plan, false); err != nil {
		return nil, err
	}
	if err := monitor.watchBuildIDs(ctx, plan, false); err != nil {
		return nil, err
	}
	current, err := stableNativeUpdateObservation(ctx, plan, true, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeUpdateObservation(plan.Original, current, plan.Mode, true); err != nil {
		return nil, err
	}
	if err := monitor.Revalidate(ctx); err != nil {
		return nil, err
	}
	record := nativeUpdateRecovery{"syswarden-native-update-recovery/v1", digest, plan.Mode, "finalize-witnessed-native-payload-result-with-runtime-activation-pending", current, evidence, true}
	raw, err := apkExecutionJSON(record)
	if err != nil {
		return nil, err
	}
	recoverySHA := apkTransitionDigest(raw)
	review := &NativeUpdateReview{recoverySHA, raw, true}
	if approvalSHA == "" {
		return review, nil
	}
	if approvalSHA != recoverySHA {
		return nil, errors.New("native recovery approval differs from independently observed exact terminal result")
	}
	if err := writeAPKTransitionBytes(d, "recovery-approval.json", raw); err != nil {
		return nil, err
	}
	if _, err := d.root.Lstat("observed.json"); err == nil {
		var original nativeUpdateObservation
		if _, err := nativeUpdateRead(d, "observed.json", &original); err != nil {
			return nil, err
		}
		if !reflect.DeepEqual(original, current) {
			return nil, errors.New("native recovery observation differs from retained completed observation")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := nativeUpdateWrite(d, "observed.json", current); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	if err := closeNativeUpdateResources(ctx, root, d, digest, armed); err != nil {
		return nil, err
	}
	if err := monitor.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err := publishNativeUpdateClosure(ctx, d, digest, execution); err != nil {
		return nil, err
	}
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	return review, nil
}
