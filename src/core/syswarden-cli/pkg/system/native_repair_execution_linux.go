//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

type nativeRepairHandoff struct {
	updateRoot, repairRoot, directory *pinnedServiceDirectory
	plan                              nativeRepairPreparation
	execution                         nativeRepairExecution
	inputs                            *nativePayloadObservationInputs
	archive                           *nativeRepairArchiveCustody
	manager                           *nativeUpdateInstallerCustody
	digest                            string
	armed                             nativeRepairArmed
	armedSHA, lastAckSHA              string
	listener                          *net.UnixListener
	nft                               func(context.Context) (string, error)
	monitor                           *nativeUpdateMonitor
	phases                            int
	generation                        *debRepairGeneration
}

func nativeRepairRequireInventory(directory *pinnedServiceDirectory, expected []string) error {
	file, err := directory.root.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := file.ReadDir(32)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) >= 32 {
		return errors.New("native repair execution inventory is unreadable or excessive")
	}
	names := make([]string, len(entries))
	for index, entry := range entries {
		names[index] = entry.Name()
	}
	wanted := slices.Clone(expected)
	slices.Sort(wanted)
	slices.Sort(names)
	if !slices.Equal(names, wanted) {
		return errors.New("native repair execution retains unknown or conflicting custody")
	}
	return nil
}

func nativeRepairLiveInventory(directory *pinnedServiceDirectory, started bool, acknowledged int, phases []string) error {
	if acknowledged < 0 || acknowledged > len(phases) {
		return errors.New("native repair callback count exceeds its fixed sequence")
	}
	names := []string{"execution-plan.json", "execution-approval.json", "armed.json", nativeRepairHelper, nativeRepairSocket}
	if started {
		names = append(names, "native-started.json")
	} else if acknowledged != 0 {
		return errors.New("native repair callbacks lack a started manager")
	}
	for _, phase := range phases[:acknowledged] {
		names = append(names, "native-hook-"+phase+".json")
	}
	return nativeRepairRequireInventory(directory, names)
}

func ApplyNativeRepair(ctx context.Context, digest string, nft func(context.Context) (string, error)) (_ *NativeRepairResult, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if !validSHA256(digest) || nft == nil {
		return nil, errors.New("native repair apply requires an exact execution review and independent observation")
	}
	updateRoot, err := openNativeUpdateRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(updateRoot)) }()
	repairRoot, err := openNativeRepairRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(repairRoot)) }()
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	directory, preparation, plan, execution, err := loadNativeRepairExecution(ctx, updateRoot, digest)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, closeAPKExecutionDirectory(directory), closeAPKExecutionDirectory(preparation))
	}()
	if err := nativeRepairRequireInventory(directory, []string{"execution-plan.json"}); err != nil {
		return nil, err
	}
	if err := nativeRepairReviewCurrent(plan, time.Now().UTC()); err != nil {
		return nil, err
	}
	manager, err := holdNativeUpdateInstaller("/usr/bin/dpkg")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, manager.Close()) }()
	if manager.expected != execution.NativeManager {
		return nil, errors.New("native repair manager differs from independent review")
	}
	archive, err := holdNativeRepairArchive(ctx, execution.Source)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, archive.Close()) }()
	monitor, err := holdNativeUpdateMonitor(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, monitor.Close()) }()
	inputs, err := nativeObservationInputsForRepair(&execution.Source)
	if err != nil {
		return nil, err
	}
	if err := monitor.holdExactNativeRepairCronWriter(inputs); err != nil {
		return nil, err
	}
	if err := monitor.watchNativePayloadRemovalAdmissionAt(ctx, inputs, true, "/"); err != nil {
		return nil, err
	}
	if err := monitor.watchNativePayloadServiceDefinitionsAt(ctx, inputs, execution.Source.Observation, true, "/"); err != nil {
		return nil, err
	}
	monitor.units, err = holdNativePayloadUnitCustodyAt(ctx, "/", inputs, execution.Source.Observation)
	if err != nil {
		return nil, err
	}
	current, err := inspectNativeRepairSourceWithRoot(ctx, NativeRepairRequest{Mode: execution.Source.Mode, OriginUpdateSHA256: execution.Source.Origin.UpdateExecutionSHA256}, nft, updateRoot, execution.Source.Schema)
	if err != nil {
		return nil, err
	}
	if err := attestNativeRepairReviewedSource(execution.Source, *current); err != nil {
		return nil, err
	}
	registration, err := observeNativeRepairRegistration(ctx, execution.Source.PackageName, execution.Source.Origin.Artifact.Version)
	if err != nil || registration != execution.Registration {
		return nil, errors.Join(errors.New("native repair registration changed after review"), err)
	}
	if err := manager.Validate(); err != nil {
		return nil, err
	}
	if err := archive.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err := monitor.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err := nativeRepairReviewCurrent(plan, time.Now().UTC()); err != nil {
		return nil, err
	}
	var archiveDescriptor int
	if execution.Schema == nativeRepairReceiptExecutionSchema {
		snapshot, err := sealNativeDEBArchive(ctx, archive.file, execution.Source.Origin.Artifact.Artifact)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, snapshot.Close()) }()
		archiveDescriptor = int(snapshot.Fd())
		if !validNativeRepairArchiveDescriptor(archiveDescriptor) {
			return nil, errors.New("native repair could not reserve an archive descriptor")
		}
	}
	approval := nativeRepairApproval{"syswarden-native-repair-approval/v1", digest, nativeRepairApprovalPurpose}
	approvalRaw, err := apkExecutionJSON(approval)
	if err != nil {
		return nil, err
	}
	// Every failure after approval remains retained debt. No original runtime,
	// activation consent, native transaction or recovery operation is replayed.
	if err := writeAPKTransitionBytes(directory, "execution-approval.json", approvalRaw); err != nil {
		return nil, err
	}
	helper, err := directory.root.OpenFile(nativeRepairHelper, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0700)
	if err != nil {
		return nil, err
	}
	target, err := nativeUpdateTarget(execution.Source.Origin.Artifact.Version, packageFormatDEB, execution.Source.PackageName)
	if err == nil {
		_, err = readNativeUpdateRetained(ctx, archive.directory.file.Name(), execution.Source.Origin.Artifact, target, helper)
	}
	err = errors.Join(err, helper.Chmod(0700), helper.Sync(), helper.Close(), directory.sync())
	if err != nil {
		return nil, err
	}
	helperIdentity, err := nativeRepairHelperIdentity(directory, execution.Source.Tool.Executable.SHA256)
	if err != nil {
		return nil, err
	}
	gate, err := nativeRepairGate(digest)
	if err != nil {
		return nil, err
	}
	dispatcher, err := updateRoot.root.OpenFile("active-hook", os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0700)
	if err != nil {
		return nil, err
	}
	n, writeErr := dispatcher.Write(gate)
	if n != len(gate) {
		writeErr = errors.Join(writeErr, errors.New("native repair dispatcher publication was incomplete"))
	}
	err = errors.Join(writeErr, dispatcher.Chmod(0700), dispatcher.Sync(), dispatcher.Close(), updateRoot.sync())
	if err != nil {
		return nil, err
	}
	active, err := readAPKNativeHookMode(updateRoot.root, "active-hook", 0700)
	if err != nil {
		return nil, err
	}
	socket := fmt.Sprintf("/proc/self/fd/%d/%s", directory.fd, nativeRepairSocket)
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	defer func() {
		if err := listener.Close(); !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, err)
		}
	}()
	if err := directory.root.Chmod(nativeRepairSocket, 0600); err != nil {
		return nil, err
	}
	info, err := directory.root.Lstat(nativeRepairSocket)
	if err != nil {
		return nil, err
	}
	armed := nativeRepairArmed{nativeRepairHandoffSchema, digest, apkTransitionDigest(approvalRaw), current.Tool, helperIdentity, active, apkTransitionStat(info.Sys().(*syscall.Stat_t)), archiveDescriptor}
	raw, err := apkExecutionJSON(armed)
	if err != nil {
		return nil, err
	}
	if err := writeAPKTransitionBytes(directory, "armed.json", raw); err != nil {
		return nil, err
	}
	h := &nativeRepairHandoff{updateRoot: updateRoot, repairRoot: repairRoot, directory: directory, plan: plan, execution: execution, inputs: inputs, archive: archive, manager: manager, digest: digest, armed: armed, armedSHA: apkTransitionDigest(raw), lastAckSHA: apkTransitionDigest(raw), listener: listener, nft: nft, monitor: monitor}
	observed, err := stableNativePayloadObservation(ctx, inputs, false, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeRepairObservation(execution.Source.Observation, observed, execution.Source.Mode, false); err != nil {
		return nil, err
	}
	if err := h.revalidateCustody(ctx); err != nil {
		return nil, err
	}
	if err := nativeRepairReviewCurrent(plan, time.Now().UTC()); err != nil {
		return nil, err
	}
	if h.execution.Schema == nativeRepairReceiptExecutionSchema {
		h.generation, err = openDEBRepairGeneration(ctx, h.execution.Source)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, h.generation.backend.close()) }()
	}
	if err := h.run(ctx); err != nil {
		return nil, err
	}
	if err := monitor.cron.Revalidate(true); err != nil {
		return nil, err
	}
	observed, err = stableNativePayloadObservation(ctx, inputs, true, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeRepairObservation(execution.Source.Observation, observed, execution.Source.Mode, true); err != nil {
		return nil, err
	}
	registration, err = observeNativeRepairRegistration(ctx, execution.Source.PackageName, execution.Source.Origin.Artifact.Version)
	if err != nil || registration != execution.Registration {
		return nil, errors.Join(errors.New("native repair final registration differs from review"), err)
	}
	if err := h.revalidateCustody(ctx); err != nil {
		return nil, err
	}
	if err := nativeUpdateWrite(directory, "observed.json", observed); err != nil {
		return nil, err
	}
	if err := nativeUpdateWrite(directory, "registration.json", registration); err != nil {
		return nil, err
	}
	if err := closeNativeRepairResources(ctx, updateRoot, directory, digest, execution, armed); err != nil {
		return nil, err
	}
	if err := publishNativeRepairClosure(ctx, directory, digest, execution); err != nil {
		return nil, err
	}
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	return &NativeRepairResult{ExecutionSHA256: digest, ActivationAuthorityUnchanged: true}, nil
}

func (h *nativeRepairHandoff) revalidateCustody(ctx context.Context) error {
	if err := attestRetainedDirectoryParent(nativeUpdateRoot, h.updateRoot, false); err != nil {
		return err
	}
	if err := attestRetainedDirectoryParent(nativeRepairRoot, h.repairRoot, false); err != nil {
		return err
	}
	if err := attestRetainedDirectoryParent(h.directory.file.Name(), h.directory, false); err != nil {
		return err
	}
	if err := h.archive.Revalidate(ctx); err != nil {
		return err
	}
	if err := h.manager.Validate(); err != nil {
		return err
	}
	return h.monitor.Revalidate(ctx)
}

func (h *nativeRepairHandoff) checkProtection(ctx context.Context, phase string) error {
	after := phase == "post-remove" || phase == "post-install"
	if err := h.monitor.cron.Revalidate(after); err != nil {
		return err
	}
	if err := h.revalidateCustody(ctx); err != nil {
		return err
	}
	current := h.execution.Source.Observation
	host, core, pending, err := captureNativeUpdateHostWitnessInputs(ctx, h.inputs, h.nft)
	if err != nil {
		return err
	}
	current.Core, current.ServiceReloadPending, current.ServiceDefinitions = core, pending, host.Definitions
	current.AdministratorSHA256, err = observeNativeUpdateAdministratorInputs(ctx, h.inputs, after, true)
	if err != nil {
		return err
	}
	current.SourcePayloadSHA256, _, current.PayloadMetadataSHA256, err = captureNativeUpdatePayloadWithInputs(ctx, h.inputs, after, false)
	if err != nil {
		return err
	}
	current, err = normalizeNativeUpdateHookHost(ctx, h.monitor.units, phase, h.phases, host, current)
	if err != nil {
		return err
	}
	return h.attestHookObservationAt(ctx, "/", current, phase)
}

func (h *nativeRepairHandoff) attestHookObservationAt(ctx context.Context, root string, current nativeUpdateObservation, phase string) error {
	if h.execution.Source.Mode == "active" {
		original := h.execution.Source.Observation.Core
		member, ok := nativeUpdateArchiveMember(h.inputs.Source.Archive, nativeActivationCorePath)
		if !ok || member.Kind != "file" || member.Mode != 0750 || original == nil || current.Core == nil || member.SHA256 != original.Executable.SHA256 {
			return errors.New("native repair lacks its authenticated running core member")
		}
		if err := attestDEBProcessPhase(ctx, root, nativeActivationCorePath, member.SHA256, *current.Core, *original, original.Executable, phase); err != nil {
			return err
		}
		current.Core = original
	}
	return attestNativeRepairObservation(h.execution.Source.Observation, current, h.execution.Source.Mode, nativeUpdateAfterPhase(packageFormatDEB, phase))
}

func (h *nativeRepairHandoff) authorize(ctx context.Context, conn *net.UnixConn, native apkNativeProcess, phase string) error {
	join := retainNativeHookCancellation(ctx, func() { _ = stopAPKNativeChild(native.PID); _ = conn.Close() })
	defer join()
	request, credentials, err := readAPKHookPacket(conn)
	if err != nil {
		return err
	}
	if request != (apkNativeHookPacket{nativeRepairHandoffSchema, h.digest, h.armedSHA, phase, "request"}) || credentials.Uid != 0 || credentials.Gid != 0 {
		return errors.New("native repair callback differs from exact armed authority")
	}
	helper, err := observeAPKNativeProcess(ctx, int(credentials.Pid))
	if err != nil {
		return err
	}
	if helper.Executable != h.armed.Helper || helper.ParentPID != native.PID || helper.PID == h.armed.Coordinator.PID || helper.Start < native.Start {
		return errors.New("native repair callback lacks original direct manager/helper lineage")
	}
	if err := nativeUpdateDescends(ctx, helper, native); err != nil {
		return err
	}
	if h.execution.Schema == nativeRepairReceiptExecutionSchema {
		operand, err := nativeRepairArchiveOperand(h.execution, h.armed)
		if err != nil {
			return err
		}
		if err := verifyNativeUpdateDEBArguments(native.PID, operand); err != nil {
			return err
		}
	}
	if err := nativeRepairValidateAuthority(h.directory, h.digest, h.execution, h.armed, true); err != nil {
		return err
	}
	gate, err := readAPKNativeHookMode(h.updateRoot.root, "active-hook", 0700)
	if err != nil || !reflect.DeepEqual(gate, h.armed.Dispatcher) {
		return errors.New("native repair dispatcher changed")
	}
	if err := nativeRepairLiveInventory(h.directory, true, h.phases, h.execution.phases()); err != nil {
		return err
	}
	if err := h.checkProtection(ctx, phase); err != nil {
		return err
	}
	coordinator, err := observeAPKNativeProcess(ctx, h.armed.Coordinator.PID)
	if err != nil {
		return err
	}
	if err := verifyNativeRepairCoordinatorAt(ctx, "/", h.execution, coordinator, h.armed.Coordinator, phase); err != nil {
		return err
	}
	again, err := observeAPKNativeProcess(ctx, helper.PID)
	if err != nil || again != helper {
		return errors.New("native repair helper changed during callback admission")
	}
	receipt, err := h.generation.observeCallback(ctx, native, phase)
	if err != nil {
		return err
	}
	ack := nativeRepairAcknowledgment{"syswarden-native-repair-acknowledgment/v1", h.digest, h.armedSHA, h.phases + 1, phase, h.lastAckSHA, native, helper, receipt}
	raw, err := apkExecutionJSON(ack)
	if err != nil {
		return err
	}
	if err := writeAPKTransitionBytes(h.directory, "native-hook-"+phase+".json", raw); err != nil {
		return err
	}
	h.lastAckSHA = apkTransitionDigest(raw)
	request.Status = "continue"
	return writeAPKHookPacket(conn, request)
}
func (h *nativeRepairHandoff) serve(ctx context.Context, native apkNativeProcess) error {
	for _, phase := range h.execution.phases() {
		conn, err := h.listener.AcceptUnix()
		if err != nil {
			return err
		}
		err = configureAPKHookConnection(conn)
		if err == nil {
			err = h.authorize(ctx, conn, native, phase)
		}
		if err != nil {
			err = errors.Join(err, stopAPKNativeChild(native.PID))
		}
		err = errors.Join(err, conn.Close())
		if err != nil {
			return err
		}
		h.phases++
	}
	return nil
}

func (h *nativeRepairHandoff) run(ctx context.Context) (result error) {
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	path := "/usr/bin/dpkg"
	packagePath, err := nativeRepairArchiveOperand(h.execution, h.armed)
	if err != nil {
		return err
	}
	args := []string{"--install", packagePath}
	if err := validateResolvedFirewallExecutable(path); err != nil {
		return err
	}
	if err := h.revalidateCustody(ctx); err != nil {
		return err
	}
	installer := h.manager
	command := exec.Command(path, args...) // #nosec G204 -- fixed native program and immutable authenticated retained archive
	command.Dir = "/"
	command.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND=noninteractive"}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var output qualificationBoundedBuffer
	output.limit = 16 << 20
	capture, err := prepareAPKNativeOutput(command, &output)
	if err != nil {
		return err
	}
	defer func() {
		for _, file := range []*os.File{capture.read, capture.write} {
			if err := file.Close(); !errors.Is(err, os.ErrClosed) {
				result = errors.Join(result, err)
			}
		}
	}()
	if err := nativeRepairValidateAuthority(h.directory, h.digest, h.execution, h.armed, false); err != nil {
		return err
	}
	if err := nativeRepairLiveInventory(h.directory, false, 0, h.execution.phases()); err != nil {
		return err
	}
	if err := attestNativeRepairDispatchInputs(ctx, h.inputs); err != nil {
		return err
	}
	if err := installer.Validate(); err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		closeErr := capture.close()
		drainErr := <-capture.done
		return errors.Join(err, closeErr, drainErr)
	}
	if err := capture.write.Close(); err != nil {
		return finishAPKNativeProcess(bounded, command, capture, err)
	}
	native, observeErr := waitNativeUpdateInstaller(bounded, command.Process.Pid, h.armed.Coordinator, installer)
	if observeErr == nil {
		observeErr = nativeUpdateWrite(h.directory, "native-started.json", nativeRepairStarted{"syswarden-native-repair-started/v1", h.digest, native})
	}
	served := make(chan error, 1)
	if observeErr == nil {
		go func() { served <- h.serve(bounded, native) }()
	} else {
		served <- observeErr
	}
	waited := make(chan error, 1)
	go func() {
		for {
			var status unix.Siginfo
			err := unix.Waitid(unix.P_PID, command.Process.Pid, &status, unix.WEXITED|unix.WNOWAIT, nil)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			waited <- err
			return
		}
	}()
	var runErr, serviceErr error
	serviceDone := false
	select {
	case runErr = <-waited:
	case serviceErr = <-served:
		serviceDone = true
		if serviceErr != nil {
			cancel()
		}
		select {
		case runErr = <-waited:
		case <-bounded.Done():
			runErr = bounded.Err()
		}
	case <-bounded.Done():
		runErr = bounded.Err()
	}
	closeErr := h.listener.Close()
	if errors.Is(closeErr, net.ErrClosed) {
		closeErr = nil
	}
	if !serviceDone {
		grace := time.NewTimer(qualificationCommandTerminationGrace)
		select {
		case serviceErr = <-served:
		case <-bounded.Done():
			cancel()
			serviceErr = <-served
		case <-grace.C:
			cancel()
			serviceErr = <-served
		}
		if !grace.Stop() {
			select {
			case <-grace.C:
			default:
			}
		}
	}
	finished := finishAPKNativeProcess(bounded, command, capture, errors.Join(runErr, serviceErr))
	phases := h.execution.phases()
	if h.phases != len(phases) {
		serviceErr = errors.Join(serviceErr, errors.New("native repair did not acknowledge every exact lifecycle phase"))
	}
	if output.overflow {
		serviceErr = errors.Join(serviceErr, errors.New("native diagnostics exceeded their retained bound"))
	}
	outputRaw := output.Bytes()
	outputErr := writeAPKTransitionBytes(h.directory, "native-output.log", outputRaw)
	exit := -1
	if command.ProcessState != nil {
		exit = command.ProcessState.ExitCode()
	}
	allErr := errors.Join(runErr, serviceErr, finished, closeErr, outputErr, ctx.Err())
	var receipt *config.DEBRepairGenerationReceipt
	if allErr == nil && exit == 0 {
		receipt, err = h.generation.confirmExit(ctx, native, command.ProcessState, h.digest)
		allErr = errors.Join(allErr, err)
	}
	record := nativeRepairNativeResult{"syswarden-native-repair-result/v1", h.digest, native, exit, allErr == nil && exit == 0, apkTransitionDigest(outputRaw), h.lastAckSHA, receipt}
	return errors.Join(allErr, nativeUpdateWrite(h.directory, "native-result.json", record))
}
