//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"

	"syswarden-cli/config"
)

// Reuse the origin proof while a coordinator holds the exact update root. No
// preparation or returned data value substitutes for that retained root lease.
func authenticateNativeRepairOriginWithRoot(ctx context.Context, root *pinnedServiceDirectory, expected nativeRepairOrigin) (_ nativeRepairOrigin, result error) {
	var empty nativeRepairOrigin
	if ctx == nil || root == nil || root.file == nil || root.file.Name() != nativeUpdateRoot || expected.Schema != "syswarden-native-repair-update-origin/v1" || !validSHA256(expected.UpdateExecutionSHA256) || !validSHA256(expected.UpdatePreparationSHA256) || !validSHA256(expected.TerminalClosureSHA256) {
		return empty, errors.New("native repair origin lacks exact retained root custody")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if err := attestRetainedDirectoryParent(nativeUpdateRoot, root, false); err != nil {
		return empty, err
	}
	// This loader rechecks the trusted release signature, manifest, native header,
	// complete archive and original source/candidate contract. No package process
	// is started and no retained record is changed by this authenticated read.
	directory, preparation, plan, execution, err := loadNativeUpdateExecution(ctx, expected.UpdateExecutionSHA256)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(directory)) }()
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(preparation)) }()
	if plan.Format != packageFormatDEB || execution.Format != packageFormatDEB || execution.PreparationSHA256 != expected.UpdatePreparationSHA256 {
		return empty, errors.New("native repair origin preparation or native format differs")
	}
	if err := attestNativeRepairReadableUpdateOrigin(plan); err != nil {
		return empty, err
	}
	closure, err := inspectNativeRepairClosedOrigin(ctx, directory, expected.UpdateExecutionSHA256, execution)
	if err != nil || closure != expected.TerminalClosureSHA256 {
		return empty, errors.Join(errors.New("native repair origin is not the exact authenticated closed update"), err)
	}
	actual := nativeRepairOriginFromClosedUpdate(plan, execution, expected.UpdateExecutionSHA256, closure)
	if err := attestNativeRepairOriginRecord(expected, actual); err != nil {
		return empty, err
	}
	return actual, ctx.Err()
}

func attestNativeRepairOriginRecord(expected, authenticated nativeRepairOrigin) error {
	before, err := apkExecutionJSON(expected)
	if err != nil {
		return err
	}
	after, err := apkExecutionJSON(authenticated)
	if err != nil || !bytes.Equal(before, after) {
		return errors.Join(errors.New("native repair serialized origin differs from authenticated original archive"), err)
	}
	return nil
}

// The injected reader exists only to exercise the actual protected file-read
// boundary with deterministic component fixtures. Production always uses the
// signature-verifying closed-origin authenticator above. A callback result is
// still required to match every serialized origin field before rehydration.
func readNativeRepairExecutionWithOrigin(ctx context.Context, directory *pinnedServiceDirectory, digest string, authenticate func(context.Context, nativeRepairOrigin) (nativeRepairOrigin, error)) (nativeRepairExecution, error) {
	var empty nativeRepairExecution
	if ctx == nil || directory == nil || directory.file == nil || directory.root == nil || !validSHA256(digest) || authenticate == nil {
		return empty, errors.New("native repair execution read lacks bounded authenticated inputs")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	directoryBefore, err := directory.file.Stat()
	if err != nil {
		return empty, err
	}
	before, err := directory.root.Lstat("execution-plan.json")
	if err != nil {
		return empty, err
	}
	var execution nativeRepairExecution
	raw, err := nativeUpdateRead(directory, "execution-plan.json", &execution)
	if err != nil || apkTransitionDigest(raw) != digest || !config.ValidDEBRepairExecutionSchema(execution.Schema, execution.Source.DEBRemovalPolicy) || execution.Operation != nativeRepairOperation || !execution.ActivationAuthorityUnchanged {
		return empty, errors.Join(errors.New("native repair execution digest or operation differs"), err)
	}
	authenticated, err := authenticate(ctx, execution.Source.Origin)
	if err != nil {
		return empty, err
	}
	if err := attestNativeRepairOriginRecord(execution.Source.Origin, authenticated); err != nil {
		return empty, err
	}
	// Only authenticated unexported fields are restored. The equality above
	// prohibits a newly supplied archive, even at the exact same native version.
	execution.Source.Origin = authenticated
	if err := validateNativeRepairExecution(execution); err != nil {
		return empty, err
	}
	confirmed, err := readAPKTransitionBytes(directory, "execution-plan.json", 16<<20)
	after, statErr := directory.root.Lstat("execution-plan.json")
	directoryAfter, directoryErr := directory.file.Stat()
	named, namedErr := os.Lstat(directory.file.Name())
	if err != nil || statErr != nil || directoryErr != nil || namedErr != nil || !bytes.Equal(raw, confirmed) || !sameWireGuardDefinitionIdentity(before, after) || !sameWireGuardDefinitionIdentity(directoryBefore, directoryAfter) || !sameWireGuardDefinitionIdentity(directoryBefore, named) {
		return empty, errors.New("native repair execution custody changed during origin authentication")
	}
	return execution, ctx.Err()
}
