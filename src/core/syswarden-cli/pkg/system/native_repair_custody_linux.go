//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
)

const nativeRepairHelper = "repair-helper"
const nativeRepairSocket = "repair-handoff.sock"

type nativeRepairArchiveCustody struct {
	directory *pinnedServiceDirectory
	file      *os.File
	source    nativeRepairSource
}

func holdNativeRepairArchive(ctx context.Context, source nativeRepairSource) (_ *nativeRepairArchiveCustody, result error) {
	if err := validateNativeRepairSource(&source); err != nil {
		return nil, err
	}
	directory, err := openNativeUpdateDirectory(filepath.Dir(nativeRepairOriginalArchivePath(source)))
	if err != nil {
		return nil, err
	}
	held := &nativeRepairArchiveCustody{directory: directory, source: source}
	defer func() {
		if result != nil {
			result = errors.Join(result, held.Close())
		}
	}()
	held.file, err = directory.root.OpenFile(source.Origin.Artifact.Artifact.Filename, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := held.Revalidate(ctx); err != nil {
		return nil, err
	}
	return held, nil
}

func (held *nativeRepairArchiveCustody) Revalidate(ctx context.Context) error {
	if ctx == nil || held == nil || held.file == nil || held.directory == nil {
		return errors.New("native repair original archive custody is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := attestRetainedDirectoryParent(held.directory.file.Name(), held.directory, false); err != nil {
		return err
	}
	if err := verifySecurePackageForInstallation(held.file, nativeRepairOriginalArchivePath(held.source), held.source.Origin.Artifact.Artifact, 0); err != nil {
		return err
	}
	return ctx.Err()
}
func (held *nativeRepairArchiveCustody) Close() error {
	if held == nil {
		return nil
	}
	var err error
	if held.file != nil {
		err = held.file.Close()
		held.file = nil
	}
	if held.directory != nil {
		err = errors.Join(err, closeAPKExecutionDirectory(held.directory))
		held.directory = nil
	}
	return err
}

func loadNativeRepairExecution(ctx context.Context, updateRoot *pinnedServiceDirectory, digest string) (*pinnedServiceDirectory, *pinnedServiceDirectory, nativeRepairPreparation, nativeRepairExecution, error) {
	var plan nativeRepairPreparation
	var execution nativeRepairExecution
	if ctx == nil || !validSHA256(digest) {
		return nil, nil, plan, execution, errors.New("native repair execution requires an exact review")
	}
	directory, err := openNativeUpdateDirectory(filepath.Join(nativeRepairRoot, "execution-"+digest))
	if err != nil {
		return nil, nil, plan, execution, err
	}
	execution, err = readNativeRepairExecutionWithOrigin(ctx, directory, digest, func(ctx context.Context, origin nativeRepairOrigin) (nativeRepairOrigin, error) {
		return authenticateNativeRepairOriginWithRoot(ctx, updateRoot, origin)
	})
	if err != nil {
		return nil, nil, plan, execution, errors.Join(err, closeAPKExecutionDirectory(directory))
	}
	preparation, plan, err := loadNativeRepairPreparation(ctx, updateRoot, execution.PreparationSHA256)
	if err != nil {
		return nil, nil, plan, execution, errors.Join(err, closeAPKExecutionDirectory(directory))
	}
	expected, err := nativeRepairExecutionFor(plan, execution.PreparationSHA256)
	expectedRaw, encodeErr := apkExecutionJSON(expected)
	actualRaw, actualErr := apkExecutionJSON(execution)
	if err != nil || encodeErr != nil || actualErr != nil || !bytes.Equal(expectedRaw, actualRaw) {
		return nil, nil, plan, execution, errors.Join(errors.New("native repair execution differs from its exact preparation"), err, encodeErr, actualErr, closeAPKExecutionDirectory(directory), closeAPKExecutionDirectory(preparation))
	}
	return directory, preparation, plan, execution, nil
}

func nativeRepairHelperIdentity(directory *pinnedServiceDirectory, digest string) (_ nativeActivationRuntimeFile, result error) {
	var empty nativeActivationRuntimeFile
	file, err := directory.root.OpenFile(nativeRepairHelper, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	actual, err := historicalNativeFile(file)
	if err != nil || !nativeRepairRuntimeFile(actual, 0700) || actual.SHA256 != digest {
		return empty, errors.Join(errors.New("native repair helper differs from original authenticated image"), err)
	}
	named, err := directory.root.Lstat(nativeRepairHelper)
	if err != nil || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != actual.Identity {
		return empty, errors.New("native repair helper named identity changed")
	}
	return actual, nil
}

func nativeRepairValidateAuthorizationRecords(directory *pinnedServiceDirectory, digest string, execution nativeRepairExecution, armed nativeRepairArmed) error {
	if err := validateNativeRepairExecution(execution); err != nil {
		return err
	}
	raw, err := readAPKTransitionBytes(directory, "execution-plan.json", 16<<20)
	expected, encodeErr := apkExecutionJSON(execution)
	if err != nil || encodeErr != nil || apkTransitionDigest(raw) != digest || !bytes.Equal(raw, expected) {
		return errors.New("native repair approved execution changed")
	}
	if _, err := nativeRepairArchiveOperand(execution, armed); err != nil {
		return err
	}
	gate, err := nativeRepairGate(digest)
	if err != nil || armed.Schema != nativeRepairHandoffSchema || armed.ExecutionSHA256 != digest || armed.Coordinator.PID <= 1 || armed.Coordinator.Start == 0 || armed.Coordinator.Executable != execution.Source.Tool.Executable || armed.Helper.SHA256 != execution.Source.Tool.Executable.SHA256 || !nativeRepairRuntimeFile(armed.Helper, 0700) || !bytes.Equal(gate, armed.Dispatcher.Content) || armed.Dispatcher.Path != "active-hook" {
		return errors.New("native repair armed authority differs from original review")
	}
	if armed.Coordinator.ParentPID <= 0 || armed.Coordinator.ParentPID == armed.Coordinator.PID || armed.Helper.Identity.Size != execution.Source.Tool.Executable.Identity.Size || armed.Dispatcher.Absent || armed.Dispatcher.LinkTarget != "" || armed.Dispatcher.Identity.Size != int64(len(gate)) || !nativeRepairRuntimeFile(nativeActivationRuntimeFile{SHA256: apkTransitionDigest(gate), Identity: armed.Dispatcher.Identity}, 0700) || armed.Socket.Mode != syscall.S_IFSOCK|0600 || armed.Socket.UID != 0 || armed.Socket.GID != 0 || armed.Socket.Inode == 0 || armed.Socket.Links != 1 {
		return errors.New("native repair helper, dispatcher or socket custody is incomplete")
	}
	var recorded nativeRepairArmed
	if _, err := nativeUpdateRead(directory, "armed.json", &recorded); err != nil || !reflect.DeepEqual(recorded, armed) {
		return errors.New("native repair armed record changed")
	}
	var approval nativeRepairApproval
	raw, err = nativeUpdateRead(directory, "execution-approval.json", &approval)
	if err != nil || approval != (nativeRepairApproval{"syswarden-native-repair-approval/v1", digest, nativeRepairApprovalPurpose}) || apkTransitionDigest(raw) != armed.ApprovalSHA256 {
		return errors.New("native repair lacks its separate exact approval")
	}
	return nil
}

func nativeRepairValidateAuthority(directory *pinnedServiceDirectory, digest string, execution nativeRepairExecution, armed nativeRepairArmed, started bool) error {
	if err := nativeRepairValidateAuthorizationRecords(directory, digest, execution, armed); err != nil {
		return err
	}
	for _, name := range []string{"native-result.json", "terminal-closed.json", "resources-closed.json", "recovery-approval.json", "recovery-review.json"} {
		if _, err := directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("native repair refuses completed, interrupted or recovery authority")
		}
	}
	if started {
		var record nativeRepairStarted
		if _, err := nativeUpdateRead(directory, "native-started.json", &record); err != nil {
			return err
		}
		if record.Schema != "syswarden-native-repair-started/v1" || record.ExecutionSHA256 != digest || record.Native.PID <= 1 || record.Native.Start == 0 || record.Native.Executable != execution.NativeManager || record.Native.ParentPID != armed.Coordinator.PID {
			return errors.New("native repair manager start witness differs")
		}
	}
	return nil
}

func verifyNativeRepairCoordinatorAt(ctx context.Context, root string, execution nativeRepairExecution, current, original apkNativeProcess, phase string) error {
	if err := validateNativeRepairExecution(execution); err != nil {
		return err
	}
	if original.Executable != execution.Source.Tool.Executable {
		return errors.New("native repair coordinator is not the original reviewed executable")
	}
	return attestDEBProcessPhase(ctx, root, qualificationPackageCLIPath, execution.Source.Tool.Executable.SHA256, current, original, execution.Source.Tool.Executable, phase)
}

func (m *nativeUpdateMonitor) holdExactNativeRepairCronWriter(inputs *nativePayloadObservationInputs) error {
	if m == nil || inputs == nil || inputs.Format != packageFormatDEB {
		return errors.New("native repair scheduling custody lacks original payload inputs")
	}
	source, present, err := nativeUpdateCronWriterMember(inputs.Source.Archive)
	if err != nil || !present {
		return errors.Join(errors.New("native repair original payload has no supported scheduling custody"), err)
	}
	candidate, present, err := nativeUpdateCronWriterMember(inputs.Candidate.Archive)
	if err != nil || !present || candidate != source {
		return errors.Join(errors.New("native repair cannot introduce different scheduling authority"), err)
	}
	m.cron, err = acquireNativeCronWriterCustody()
	return err
}
