//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"syswarden-cli/config"
)

// This observer reauthenticates the original signed archive without creating
// a preparation, package process or activation authority. The caller retains
// the exact native update root lock across this observation.
// This is still read-only source evidence, never repair execution authority.
func inspectNativeRepairSourceWithRoot(ctx context.Context, request NativeRepairRequest, nft func(context.Context) (string, error), root *pinnedServiceDirectory, reviewedSourceSchema string) (_ *nativeRepairSource, result error) {
	if ctx == nil || root == nil || root.file == nil || root.file.Name() != nativeUpdateRoot || (request.Mode != "active" && request.Mode != "inactive") || !validSHA256(request.OriginUpdateSHA256) || nft == nil {
		return nil, errors.New("native repair observation lacks exact retained root custody")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := attestRetainedDirectoryParent(nativeUpdateRoot, root, false); err != nil {
		return nil, err
	}
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	d, preparation, plan, execution, err := loadNativeUpdateExecution(ctx, request.OriginUpdateSHA256)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(preparation)) }()
	if plan.Format != packageFormatDEB || execution.Format != packageFormatDEB {
		return nil, errors.New("native exact reinstall currently supports only an intact DEB source")
	}
	if err := attestNativeRepairReadableUpdateOrigin(plan); err != nil {
		return nil, err
	}
	closure, err := inspectNativeRepairClosedOrigin(ctx, d, request.OriginUpdateSHA256, execution)
	if err != nil {
		return nil, err
	}
	for _, entry := range []struct {
		directory *pinnedServiceDirectory
		name      string
	}{{root, "active-hook"}, {d, nativeUpdateSocket}} {
		if _, err := entry.directory.root.Lstat(entry.name); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("native exact reinstall origin retains an active execution resource")
		}
	}
	name, format, err := nativeUpdateRegistration(ctx)
	if err != nil {
		return nil, err
	}
	if name != plan.PackageName || format != packageFormatDEB {
		return nil, errors.New("native exact reinstall installed identity differs from authenticated origin")
	}
	if err := nativeUpdateDEBSelectedRegistration(ctx, name, plan.Candidate.Version, nativeUpdateReadCommand); err != nil {
		return nil, err
	}
	tool, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	if err := attestNativeRepairTool(plan.Candidate, tool); err != nil {
		return nil, err
	}
	// Exact reinstall reviews the installed original. Establish its named
	// inode before the repair can publish preparation or start dpkg.
	if err := attestDEBProcessPhase(ctx, "/", qualificationPackageCLIPath, tool.Executable.SHA256, tool, tool, tool.Executable, "pre-install"); err != nil {
		return nil, errors.Join(errors.New("native exact reinstall requires its original installed CLI"), err)
	}
	// The closed origin supplies observation data only. No update preparation
	// or update execution authority is synthesized for an exact reinstall.
	origin := nativeRepairOriginFromClosedUpdate(plan, execution, request.OriginUpdateSHA256, closure)
	if reviewedSourceSchema == "" {
		reviewedSourceSchema = origin.freshSourceSchema
	}
	source := &nativeRepairSource{Schema: reviewedSourceSchema, Operation: nativeRepairOperation, Mode: request.Mode, PackageName: name, Format: format, Origin: origin, Tool: tool}
	if origin.Artifact.Archive.debPostInvoke {
		source.DEBRemovalPolicy, err = nativeDEBRemovalFinishPolicy(tool.Executable.SHA256)
		if err != nil {
			return nil, err
		}
	}
	inputs, err := nativeObservationInputsForRepair(source)
	if err != nil {
		return nil, err
	}
	if err := attestNativeRepairTriggerQueue(ctx, inputs); err != nil {
		return nil, err
	}
	observed, err := stableNativePayloadObservation(ctx, inputs, false, nft)
	if err != nil {
		return nil, err
	}
	confirmedTool, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || confirmedTool != tool {
		return nil, errors.Join(errors.New("native exact reinstall helper changed during source observation"), err)
	}
	confirmedClosure, err := inspectNativeRepairClosedOrigin(ctx, d, request.OriginUpdateSHA256, execution)
	if err != nil || confirmedClosure != closure {
		return nil, errors.Join(errors.New("native exact reinstall origin changed during source observation"), err)
	}
	target, err := nativeUpdateTarget(plan.Candidate.Version, format, name)
	if err != nil {
		return nil, err
	}
	if _, err := readNativeUpdateRetained(ctx, filepath.Join(preparation.file.Name(), "candidate"), plan.Candidate, target, nil); err != nil {
		return nil, err
	}
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	source.Observation = observed
	if plan.Candidate.Archive.debPostInvoke && nativeDEBCooperativeSource(plan.SourceContract) {
		raw, err := apkExecutionJSON(source)
		if err != nil {
			return nil, err
		}
		if err := config.VerifyCooperativeRepairOrigin(ctx, raw); err != nil {
			return nil, err
		}
	}
	return source, ctx.Err()
}

// Exact reinstall must remain independently readable by both runtime debt
// consumers before a new preparation can be published.
func attestNativeRepairReadableUpdateOrigin(plan *nativeUpdatePreparation) error {
	if !plan.Candidate.Archive.debPostInvoke || nativeUpdateHistoricalDEBRelations(plan) {
		return nil
	}
	if plan.Schema != nativeUpdatePreparationV1 || plan.Format != packageFormatDEB || plan.Source.Archive.descriptor.descriptor.NativePayloadProtocol != nativeUpdateProtocol || plan.Candidate.Archive.descriptor.descriptor.NativePayloadProtocol != nativeUpdateProtocol || !validNativeProductPackageName(plan.PackageName) || !strings.HasPrefix(plan.Source.Version, "v5.") || !strings.HasPrefix(plan.Candidate.Version, "v5.") {
		return errors.New("cooperative repair requires both authenticated v5 Debian release profiles")
	}
	if err := validateQualificationUpgrade(plan.Source.Version, plan.Candidate.Version); err != nil {
		return err
	}
	contract := nativeUpdateProtocol
	if plan.Source.Archive.debPostInvoke {
		contract = nativeUpdateDEBPostInvokeSource
	}
	if plan.SourceContract != contract {
		return errors.New("cooperative repair source contract differs from the authenticated archive")
	}
	return nil
}

// Called only after signed artifact authentication and positive terminal and
// resource closure. Existing repair records retain their own source schema.
func nativeRepairOriginFromClosedUpdate(plan *nativeUpdatePreparation, execution nativeUpdateExecution, executionSHA256, terminalSHA256 string) nativeRepairOrigin {
	schema := nativeRepairSourceV1
	if plan.Schema == nativeUpdatePreparationV2 && nativeUpdateHistoricalDEBRelations(plan) {
		schema = nativeRepairSourceV2
	}
	return nativeRepairOrigin{
		Schema: "syswarden-native-repair-update-origin/v1", UpdateExecutionSHA256: executionSHA256,
		UpdatePreparationSHA256: execution.PreparationSHA256, TerminalClosureSHA256: terminalSHA256,
		Artifact: plan.Candidate, freshSourceSchema: schema,
	}
}

func attestNativeRepairTool(original nativeUpdateArtifactRecord, tool apkNativeProcess) error {
	cli, ok := nativeUpdateArchiveMember(original.Archive, qualificationPackageCLIPath)
	if !ok || cli.Kind != "file" || !validSHA256(cli.SHA256) || tool.PID <= 1 || tool.Start == 0 || tool.Executable.SHA256 != cli.SHA256 || tool.Executable.Identity.Links != 1 || original.Archive.descriptor.descriptor.NativePayloadProtocol != nativeUpdateProtocol {
		return errors.New("native exact reinstall helper is not the authenticated original CLI")
	}
	return nil
}

// Only an exact, positive, resource-closed terminal record permits inspection
// as history. Today's numeric PID may have been reused; original PID plus start
// remain bound historical evidence. The live apply/recovery inspector retains
// its independent process-absence check and does not call this history helper.
func inspectNativeRepairClosedOrigin(ctx context.Context, d *pinnedServiceDirectory, digest string, execution nativeUpdateExecution) (string, error) {
	first, err := readNativeRepairClosedRecords(ctx, d, digest, execution)
	if err != nil {
		return "", err
	}
	if _, _, _, err := inspectNativeUpdatePositiveRecords(ctx, d, digest, execution); err != nil {
		return "", err
	}
	last, err := readNativeRepairClosedRecords(ctx, d, digest, execution)
	if err != nil || first != last {
		return "", errors.Join(errors.New("native exact reinstall terminal origin changed during inspection"), err)
	}
	return first, ctx.Err()
}

func readNativeRepairClosedRecords(ctx context.Context, d *pinnedServiceDirectory, digest string, execution nativeUpdateExecution) (string, error) {
	if ctx == nil || d == nil || !validSHA256(digest) {
		return "", errors.New("native exact reinstall origin inspection is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if execution.Schema != "syswarden-native-update-execution/v1" || execution.Format != packageFormatDEB || !execution.RuntimeActivationPending || (execution.Mode != "active" && execution.Mode != "inactive") || !validNativeProductPackageName(execution.PackageName) {
		return "", errors.New("native exact reinstall origin is not a supported update execution")
	}
	var actual nativeUpdateExecution
	raw, err := nativeUpdateRead(d, "execution-plan.json", &actual)
	if err != nil || apkTransitionDigest(raw) != digest || !reflect.DeepEqual(actual, execution) {
		return "", errors.New("native exact reinstall origin execution differs")
	}
	var closed nativeUpdateTerminalClosed
	raw, err = nativeUpdateRead(d, "terminal-closed.json", &closed)
	if err != nil {
		return "", errors.Join(errors.New("native exact reinstall requires terminal update provenance; execution replay is refused"), err)
	}
	closureDigest := apkTransitionDigest(raw)
	if closed.Schema != "syswarden-native-update-closed/v1" || closed.ExecutionSHA256 != digest || closed.Mode != execution.Mode || !closed.RuntimeActivationPending {
		return "", errors.New("native exact reinstall terminal provenance is foreign")
	}
	names, err := nativeUpdateTerminalRecords(execution)
	if err != nil {
		return "", err
	}
	var recovery *nativeUpdateRecovery
	if _, err := d.root.Lstat("recovery-approval.json"); err == nil {
		recovery = &nativeUpdateRecovery{}
		if _, err := nativeUpdateRead(d, "recovery-approval.json", recovery); err != nil {
			return "", err
		}
		if recovery.Schema != "syswarden-native-update-recovery/v1" || recovery.ExecutionSHA256 != digest || recovery.Mode != execution.Mode || recovery.Action != "finalize-witnessed-native-payload-result-with-runtime-activation-pending" || !recovery.RuntimeActivationPending {
			return "", errors.New("native exact reinstall origin recovery approval is foreign")
		}
		names = append(names, "recovery-approval.json")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if len(names) != len(closed.Records) {
		return "", errors.New("native exact reinstall origin has incomplete or foreign witnesses")
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		want := closed.Records[name]
		raw, err := readAPKTransitionBytes(d, name, 16<<20)
		if err != nil || !validSHA256(want) || apkTransitionDigest(raw) != want {
			return "", errors.New("native exact reinstall terminal witness changed")
		}
	}
	if closed.Records["execution-plan.json"] != digest {
		return "", errors.New("native exact reinstall terminal execution binding differs")
	}
	var resources nativeUpdateResourcesClosed
	if _, err := nativeUpdateRead(d, "resources-closed.json", &resources); err != nil {
		return "", err
	}
	if resources != (nativeUpdateResourcesClosed{"syswarden-native-update-resources-closed/v1", digest, true, true, true}) {
		return "", errors.New("native exact reinstall origin resources are unresolved")
	}
	var observed nativeUpdateObservation
	if _, err := nativeUpdateRead(d, "observed.json", &observed); err != nil {
		return "", err
	}
	if err := attestNativeUpdateObservation(execution.Original, observed, execution.Mode, true); err != nil {
		return "", err
	}
	if recovery != nil {
		expected := map[string]string{}
		for _, name := range names {
			if name != "execution-plan.json" && name != "observed.json" && name != "resources-closed.json" && name != "recovery-approval.json" {
				expected[name] = closed.Records[name]
			}
		}
		if !reflect.DeepEqual(expected, recovery.Evidence) || !reflect.DeepEqual(recovery.Observation, observed) {
			return "", errors.New("native exact reinstall recovered origin differs from its positive witnesses")
		}
	}
	if _, err := d.root.Lstat(nativeUpdateSocket); !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("native exact reinstall terminal origin still has a transport")
	}
	return closureDigest, ctx.Err()
}
