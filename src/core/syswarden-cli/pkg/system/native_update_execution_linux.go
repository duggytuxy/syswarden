//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

const nativeUpdateSocket = "native-handoff.sock"
const nativeUpdateHelper = "candidate-helper"
const nativeUpdateHandoffSchema = "syswarden-native-update-handoff/v1"

type nativeUpdateApproval struct {
	Schema          string `json:"schema"`
	ExecutionSHA256 string `json:"execution_sha256"`
	Purpose         string `json:"purpose"`
}
type nativeUpdateArmed struct {
	Schema          string                      `json:"schema"`
	ExecutionSHA256 string                      `json:"execution_sha256"`
	ApprovalSHA256  string                      `json:"approval_sha256"`
	Coordinator     apkNativeProcess            `json:"coordinator"`
	Helper          nativeActivationRuntimeFile `json:"helper"`
	Dispatcher      apkTransitionHostEntry      `json:"dispatcher"`
	Socket          apkTransitionIdentity       `json:"socket"`
}
type nativeUpdateStarted struct {
	Schema          string           `json:"schema"`
	ExecutionSHA256 string           `json:"execution_sha256"`
	Native          apkNativeProcess `json:"native"`
}
type nativeUpdateHandoff struct {
	stoppedRPM        *rpmRescueExecutionGuard
	debPredecessor    *nativeHistoricalDEBPredecessor
	debArchiveOperand string
	debSourceCLI      *os.File
	debSourceBinding  *nativeActivationRuntimeFile
	root, directory   *pinnedServiceDirectory
	plan              *nativeUpdatePreparation
	execution         nativeUpdateExecution
	digest            string
	armed             nativeUpdateArmed
	armedSHA          string
	listener          *net.UnixListener
	nft               func(context.Context) (string, error)
	monitor           *nativeUpdateMonitor
	rpm               *nativeRPMConsumerCustody
	rpmDelta          *nativeRPMOwnedDelta
	phases            int
}

func nativeUpdatePhases(format, contract string) ([]string, error) {
	if format != packageFormatDEB && format != packageFormatRPM {
		return nil, errors.New("native phase format is unsupported")
	}
	// dpkg runs the old prerm and old postrm, and the new preinst and
	// postinst. Only the authenticated source determines the postrm phase.
	if format == packageFormatDEB && contract == nativeUpdateDEBPostInvokeSource {
		return []string{"pre-remove", "pre-install", "post-install"}, nil
	}
	if contract == nativeUpdateProtocol {
		if format == packageFormatDEB {
			return []string{"pre-remove", "pre-install", "post-remove", "post-install"}, nil
		}
		return []string{"pre-install", "post-install", "pre-remove", "post-remove"}, nil
	}
	if contract == "historical-4.10.4-deb-noop-upgrade-v1" && format == packageFormatDEB || contract == "historical-4.10.4-rpm-manager-refresh-v1" && format == packageFormatRPM {
		return []string{"pre-install", "post-install"}, nil
	}
	return nil, errors.New("native phase source contract is unsupported")
}
func nativeUpdateGate(digest string) ([]byte, error) {
	if !validSHA256(digest) {
		return nil, errors.New("native gate digest is invalid")
	}
	return []byte("#!/bin/sh\nset -eu\n[ \"$#\" -eq 1 ] || exit 1\ncase \"$1\" in pre-install|post-install|pre-remove|post-remove) ;; *) exit 1 ;; esac\nexec " + nativeUpdateRoot + "/execution-" + digest + "/" + nativeUpdateHelper + " internal-native-update-hook --execution-plan " + digest + " --phase \"$1\"\n"), nil
}
func nativeUpdateHelperIdentity(d *pinnedServiceDirectory, expected string) (result nativeActivationRuntimeFile, err error) {
	file, err := d.root.OpenFile(nativeUpdateHelper, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nativeActivationRuntimeFile{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return nativeActivationRuntimeFile{}, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0700 || info.Size() <= 0 || info.Size() > maximumStandalonePayloadBytes || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
		return nativeActivationRuntimeFile{}, errors.New("retained native helper metadata is unsafe")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, info.Size()+1))
	if err != nil {
		return nativeActivationRuntimeFile{}, err
	}
	if n != info.Size() {
		return nativeActivationRuntimeFile{}, errors.New("retained helper read was incomplete")
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if digest != expected {
		return nativeActivationRuntimeFile{}, errors.New("retained native helper differs from candidate payload")
	}
	after, err := d.root.Lstat(nativeUpdateHelper)
	if err != nil || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != apkTransitionStat(st) {
		return nativeActivationRuntimeFile{}, errors.New("retained native helper changed")
	}
	return nativeActivationRuntimeFile{Identity: apkTransitionStat(st), SHA256: digest}, nil
}
func nativeUpdateValidateAuthority(d *pinnedServiceDirectory, digest string, armed nativeUpdateArmed, started bool) error {
	var execution nativeUpdateExecution
	raw, err := nativeUpdateRead(d, "execution-plan.json", &execution)
	if err != nil || apkTransitionDigest(raw) != digest {
		return errors.New("native execution proposal changed")
	}
	if execution.Schema != "syswarden-native-update-execution/v1" || !execution.RuntimeActivationPending {
		return errors.New("native execution contract changed")
	}
	var approval nativeUpdateApproval
	raw, err = nativeUpdateRead(d, "execution-approval.json", &approval)
	if err != nil {
		return err
	}
	if approval.Schema != "syswarden-native-update-approval/v1" || approval.ExecutionSHA256 != digest || approval.Purpose != "explicit-native-payload-execution" || apkTransitionDigest(raw) != armed.ApprovalSHA256 {
		return errors.New("native execution approval changed")
	}
	for _, name := range []string{"native-result.json", "terminal-closed.json", "recovery-approval.json"} {
		if _, err := d.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("native hook refuses completed or recovery execution")
		}
	}
	if started {
		var record nativeUpdateStarted
		if _, err := nativeUpdateRead(d, "native-started.json", &record); err != nil {
			return err
		}
		if record.Schema != "syswarden-native-update-started/v1" || record.ExecutionSHA256 != digest || record.Native.PID <= 1 {
			return errors.New("native start custody is incomplete")
		}
	}
	return nil
}
func loadNativeUpdateExecution(ctx context.Context, digest string) (*pinnedServiceDirectory, *pinnedServiceDirectory, *nativeUpdatePreparation, nativeUpdateExecution, error) {
	var execution nativeUpdateExecution
	if !validSHA256(digest) {
		return nil, nil, nil, execution, errors.New("native execution digest is invalid")
	}
	d, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, "execution-"+digest))
	if err != nil {
		return nil, nil, nil, execution, err
	}
	raw, err := nativeUpdateRead(d, "execution-plan.json", &execution)
	if err != nil || apkTransitionDigest(raw) != digest {
		return nil, nil, nil, execution, errors.Join(errors.New("native execution proposal changed"), err, closeAPKExecutionDirectory(d))
	}
	preparation, plan, err := loadNativeUpdatePreparation(ctx, execution.PreparationSHA256)
	if err != nil {
		return nil, nil, nil, execution, errors.Join(err, closeAPKExecutionDirectory(d))
	}
	expected, err := nativeUpdateExecutionFor(plan, execution.PreparationSHA256)
	if err == nil {
		err = validateNativeRPMExecutionContract(execution.RPMContract, plan, execution.PreparationSHA256)
	}
	expected.RPMContract = execution.RPMContract
	if err != nil || !reflect.DeepEqual(expected, execution) {
		return nil, nil, nil, execution, errors.Join(errors.New("native execution differs from original preparation"), err, closeAPKExecutionDirectory(d), closeAPKExecutionDirectory(preparation))
	}
	return d, preparation, plan, execution, nil
}
func ApplyNativeUpdate(ctx context.Context, digest string, nft func(context.Context) (string, error)) (_ *NativeUpdateResult, result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if nft == nil {
		return nil, errors.New("native observation is unavailable")
	}
	root, err := openNativeUpdateRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	d, preparation, plan, execution, err := loadNativeUpdateExecution(ctx, digest)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(preparation)) }()
	if err := admitNativeUpdateFormat(plan.Format); err != nil {
		return nil, err
	}
	var rpmDelta *nativeRPMOwnedDelta
	if plan.Format == packageFormatRPM {
		rpmDelta, err = holdNativeRPMOwnedDelta(root, d, digest, execution.RPMContract)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, rpmDelta.Close()) }()
	}
	monitor, err := holdNativeUpdateMonitor(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, monitor.Close()) }()
	if err := monitor.holdCronWriter(plan, false); err != nil {
		return nil, err
	}
	if err := monitor.watchRemovalAdmission(ctx, plan, true); err != nil {
		return nil, err
	}
	if err := monitor.holdDEBSharedParents(plan, "/"); err != nil {
		return nil, err
	}
	if err := monitor.watchServiceDefinitions(ctx, plan, true); err != nil {
		return nil, err
	}
	if err := monitor.watchBuildIDs(ctx, plan, true); err != nil {
		return nil, err
	}
	monitor.units, err = holdNativeUpdateUnitCustodyAt(ctx, "/", plan)
	if err != nil {
		return nil, err
	}
	current, err := stableNativeUpdateObservation(ctx, plan, false, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeUpdateObservation(plan.Original, current, plan.Mode, false); err != nil {
		return nil, err
	}
	coordinator, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	sourceCLI, ok := nativeUpdateArchiveMember(plan.Source.Archive, qualificationPackageCLIPath)
	if !ok || (coordinator.Executable.SHA256 != sourceCLI.SHA256 && coordinator.Executable.SHA256 != execution.CandidateCLISHA256) {
		return nil, errors.New("native coordinator is neither authenticated source nor candidate CLI")
	}
	if execution.SourceExecutableFence != "" && coordinator.Executable.SHA256 != execution.CandidateCLISHA256 {
		return nil, errors.New("historical native migration must use the authenticated external candidate coordinator")
	}
	var debSource *nativeActivationRuntimeFile
	var debSourceFile *os.File
	if cooperativeDEBCoordinator(execution) {
		expected, err := retainDEBSourcePayload(ctx, "/", preparation, plan)
		if err != nil {
			return nil, err
		}
		host, err := os.OpenRoot("/")
		if err != nil {
			return nil, err
		}
		file, value, readErr := openDEBCoordinatorPayload(debCoordinatorReader(host), qualificationPackageCLIPath)
		closeErr := host.Close()
		if file != nil {
			defer func() { result = errors.Join(result, file.Close()) }()
		}
		if readErr != nil || closeErr != nil || value != expected || value.SHA256 != sourceCLI.SHA256 || value.Identity.Size != sourceCLI.Size || int64(value.Identity.Mode&07777) != sourceCLI.Mode {
			return nil, errors.Join(errors.New("DEB installed CLI differs from the authenticated source"), readErr, closeErr)
		}
		debSource, debSourceFile = &value, file
	}
	approval := nativeUpdateApproval{"syswarden-native-update-approval/v1", digest, "explicit-native-payload-execution"}
	approvalRaw, err := apkExecutionJSON(approval)
	if err != nil {
		return nil, err
	}
	// A failed preparation after this point remains visible debt. Nothing is
	// silently removed, retried or used to approve changed host state.
	if execution.SourceExecutableFence == "" {
		if err := revalidateHistoricalDEBThreatList(ctx, plan, monitor); err != nil {
			return nil, err
		}
		if err := writeAPKTransitionBytes(d, "execution-approval.json", approvalRaw); err != nil {
			return nil, err
		}
	}
	if execution.SourceExecutableFence != "" {
		if err := acquireNativeUpdateHistoricalFence(ctx, d, digest, plan, coordinator, monitor, approvalRaw); err != nil {
			return nil, err
		}
	}
	h, err := armOriginalNativeUpdateHandoff(ctx, root, d, preparation, plan, execution, digest, coordinator, approvalRaw)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := h.listener.Close(); !errors.Is(closeErr, net.ErrClosed) {
			result = errors.Join(result, closeErr)
		}
	}()
	h.debSourceCLI, h.debSourceBinding = debSourceFile, debSource
	h.nft, h.monitor, h.rpmDelta = nft, monitor, rpmDelta
	if rpmDelta != nil {
		h.rpm, err = holdNativeRPMConsumer(ctx, plan)
		if err != nil {
			return nil, err
		}
		defer func() { result = errors.Join(result, h.rpm.Close()) }()
		plan.rpmState = h.rpm.state
		observed := nativeRPMApplyObservation{"syswarden-rpm-apply-observation/v1", digest, cloneNativeRPMState(h.rpm.state), false}
		if err := nativeUpdateWrite(d, "native-rpm-observed.json", observed); err != nil {
			return nil, err
		}
		if err := rpmDelta.Seal(ctx, h); err != nil {
			return nil, err
		}
		if err := compareNativeRPMExecutionProof(ctx, execution.RPMContract, h.rpm, rpmDelta); err != nil {
			return nil, err
		}
	}
	current, err = stableNativeUpdateObservation(ctx, plan, false, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeUpdateObservation(plan.Original, current, plan.Mode, false); err != nil {
		return nil, err
	}
	if err := monitor.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err := h.run(ctx, filepath.Join(preparation.file.Name(), "candidate", plan.Candidate.Artifact.Filename)); err != nil {
		return nil, err
	}
	if monitor.cron != nil {
		if err := monitor.cron.Revalidate(true); err != nil {
			return nil, err
		}
	}
	current, err = stableNativeUpdateObservation(ctx, plan, true, nft)
	if err != nil {
		return nil, err
	}
	if err := attestNativeUpdateObservation(plan.Original, current, plan.Mode, true); err != nil {
		return nil, err
	}
	if err := monitor.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err := nativeUpdateWrite(d, "observed.json", current); err != nil {
		return nil, err
	}
	if err := closeNativeUpdateResources(ctx, root, d, digest, h.armed); err != nil {
		return nil, err
	}
	if err := publishNativeUpdateClosure(ctx, d, digest, execution); err != nil {
		return nil, err
	}
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return nil, err
	}
	return &NativeUpdateResult{digest, true}, nil
}
func armOriginalNativeUpdateHandoff(ctx context.Context, root, d, preparation *pinnedServiceDirectory, plan *nativeUpdatePreparation,
	execution nativeUpdateExecution, digest string, coordinator apkNativeProcess, approvalRaw []byte) (_ *nativeUpdateHandoff, result error) {
	helper, err := d.root.OpenFile(nativeUpdateHelper, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0700)
	if err != nil {
		return nil, err
	}
	target, err := nativeUpdateTarget(plan.Candidate.Version, plan.Format, plan.PackageName)
	if err == nil {
		_, err = readNativeUpdateRetained(ctx, filepath.Join(preparation.file.Name(), "candidate"), plan.Candidate, target, helper)
	}
	err = errors.Join(err, helper.Chmod(0700), helper.Sync(), helper.Close(), d.sync())
	if err != nil {
		return nil, err
	}
	helperIdentity, err := nativeUpdateHelperIdentity(d, execution.CandidateCLISHA256)
	if err != nil {
		return nil, err
	}
	gate, err := nativeUpdateGate(digest)
	if err != nil {
		return nil, err
	}
	dispatcher, err := root.root.OpenFile("active-hook", os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0700)
	if err != nil {
		return nil, err
	}
	_, writeErr := dispatcher.Write(gate)
	err = errors.Join(writeErr, dispatcher.Chmod(0700), dispatcher.Sync(), dispatcher.Close(), root.sync())
	if err != nil {
		return nil, err
	}
	active, err := readAPKNativeHookMode(root.root, "active-hook", 0700)
	if err != nil {
		return nil, err
	}
	socket := fmt.Sprintf("/proc/self/fd/%d/%s", d.fd, nativeUpdateSocket)
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	defer func() {
		if result != nil {
			result = errors.Join(result, listener.Close())
		}
	}()
	if err := d.root.Chmod(nativeUpdateSocket, 0600); err != nil {
		return nil, err
	}
	info, err := d.root.Lstat(nativeUpdateSocket)
	if err != nil {
		return nil, err
	}
	armed := nativeUpdateArmed{Schema: nativeUpdateHandoffSchema, ExecutionSHA256: digest, ApprovalSHA256: apkTransitionDigest(approvalRaw), Coordinator: coordinator, Helper: helperIdentity, Dispatcher: active, Socket: apkTransitionStat(info.Sys().(*syscall.Stat_t))}
	raw, err := apkExecutionJSON(armed)
	if err != nil {
		return nil, err
	}
	if err := writeAPKTransitionBytes(d, "armed.json", raw); err != nil {
		return nil, err
	}
	return &nativeUpdateHandoff{root: root, directory: d, plan: plan, execution: execution, digest: digest, armed: armed,
		armedSHA: apkTransitionDigest(raw), listener: listener}, nil
}
func nativeUpdateAfterPhase(format, phase string) bool {
	return phase == "post-install" || phase == "post-remove" || format == packageFormatRPM && phase == "pre-remove"
}
func (h *nativeUpdateHandoff) checkProtection(ctx context.Context, phase string) error {
	if h.stoppedRPM != nil {
		return h.stoppedRPM.checkPhase(ctx, h, phase)
	}
	if cooperativeDEBCoordinator(h.execution) {
		if h.debSourceCLI == nil || h.debSourceBinding == nil {
			return errors.New("DEB hook lacks the retained installed CLI")
		}
		value, err := historicalNativeFile(h.debSourceCLI)
		if err != nil || value.SHA256 != h.debSourceBinding.SHA256 || !matchesDEBSourcePhase(value.Identity, h.debSourceBinding.Identity, phase) {
			return errors.Join(errors.New("DEB retained source executable differs from the hook phase"), err)
		}
		// The installed source and retained candidate may use the earlier v1
		// helper. The original coordinator always checks the physical phase.
		if err := verifyNativeUpdateCoordinator(ctx, h.directory, h.armed, phase); err != nil {
			return err
		}
	}
	after := nativeUpdateAfterPhase(h.plan.Format, phase)
	if h.monitor.cron != nil {
		if err := h.monitor.cron.Revalidate(after); err != nil {
			return err
		}
	}
	if err := h.monitor.Revalidate(ctx); err != nil {
		return err
	}
	current := h.plan.Original
	var err error
	var host nativeUpdateHostWitness
	host, current.Core, current.ServiceReloadPending, err = captureNativeUpdateHostWitness(ctx, h.plan, h.nft)
	current.ServiceDefinitions = host.Definitions
	if err != nil {
		return err
	}
	current.AdministratorSHA256, err = observeNativeUpdateAdministrator(ctx, h.plan, after, true)
	if err != nil {
		return err
	}
	current.SourcePayloadSHA256, _, current.PayloadMetadataSHA256, err = captureNativeUpdatePayloadWith(ctx, h.plan, after, false)
	if err != nil {
		return err
	}
	current.BuildIDUnrelatedSHA256, err = observeNativeUpdateBuildIDs(ctx, h.plan, after, false)
	if err != nil {
		return err
	}
	// Native ownership and reason APIs are checked outside the manager's locked
	// transaction. Hooks preserve the original independent protection witness.
	if !after {
		current.NativeScriptsSHA256 = h.plan.Original.NativeScriptsSHA256
	}
	current, err = normalizeNativeUpdateHookHost(ctx, h.monitor.units, phase, h.phases, host, current)
	if err != nil {
		return err
	}
	return attestNativeUpdateHookObservationAt(ctx, "/", h.plan, current, phase)
}
func nativeUpdateDescends(ctx context.Context, helper, native apkNativeProcess) error {
	pid := helper.ParentPID
	for depth := 0; depth < 4; depth++ {
		parent, err := observeAPKNativeProcess(ctx, pid)
		if err != nil {
			return err
		}
		if pid == native.PID {
			if parent != native {
				return errors.New("native hook ancestor changed")
			}
			return nil
		}
		if parent.ParentPID <= 1 || parent.Executable.Identity.UID != 0 || parent.Executable.Identity.GID != 0 {
			return errors.New("native hook intermediary is untrusted")
		}
		// RPM may retain its ordinary /bin/sh wrapper above the exec'd dispatcher.
		shell, err := os.Stat("/bin/sh")
		if err != nil || apkTransitionStat(shell.Sys().(*syscall.Stat_t)) != parent.Executable.Identity {
			return errors.New("native hook ancestry includes an unrelated process")
		}
		pid = parent.ParentPID
	}
	return errors.New("native hook has no bounded original package-manager ancestor")
}
func (h *nativeUpdateHandoff) authorize(ctx context.Context, conn *net.UnixConn, native apkNativeProcess, phase string) error {
	join := retainNativeHookCancellation(ctx, func() { _ = stopAPKNativeChild(native.PID); _ = conn.Close() })
	defer join()
	request, credentials, err := readAPKHookPacket(conn)
	if err != nil {
		return err
	}
	if request != (apkNativeHookPacket{nativeUpdateHandoffSchema, h.digest, h.armedSHA, phase, "request"}) || credentials.Uid != 0 || credentials.Gid != 0 {
		return errors.New("native hook request differs from exact execution custody")
	}
	helper, err := observeAPKNativeProcess(ctx, int(credentials.Pid))
	if err != nil {
		return err
	}
	if helper.Executable != h.armed.Helper {
		return errors.New("native hook is not the retained authenticated candidate helper")
	}
	if err := nativeUpdateDescends(ctx, helper, native); err != nil {
		return err
	}
	if h.debArchiveOperand != "" {
		if err := verifyNativeUpdateDEBArguments(native.PID, h.debArchiveOperand); err != nil {
			return err
		}
	}
	if err := nativeUpdateValidateAuthority(h.directory, h.digest, h.armed, true); err != nil {
		return err
	}
	gate, err := readAPKNativeHookMode(h.root.root, "active-hook", 0700)
	if err != nil || !reflect.DeepEqual(gate, h.armed.Dispatcher) {
		return errors.New("native dispatcher changed")
	}
	if err := h.checkProtection(ctx, phase); err != nil {
		return err
	}
	if h.debArchiveOperand != "" {
		if h.debPredecessor == nil {
			return errors.New("historical Debian update lacks the original predecessor generation")
		}
		if err := h.debPredecessor.attestHook(ctx, native, phase); err != nil {
			return err
		}
	}
	again, err := observeAPKNativeProcess(ctx, helper.PID)
	if err != nil || again != helper {
		return errors.New("native hook helper changed during authorization")
	}
	if err := nativeUpdateWrite(h.directory, "native-hook-"+phase+".json", apkNativeHookAcknowledgment{Request: request, Native: native, Helper: helper}); err != nil {
		return err
	}
	request.Status = "continue"
	return writeAPKHookPacket(conn, request)
}
func (h *nativeUpdateHandoff) serve(ctx context.Context, native apkNativeProcess) error {
	phases, err := nativeUpdatePhases(h.plan.Format, h.plan.SourceContract)
	if err != nil {
		return err
	}
	for _, phase := range phases {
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

// Only the authenticated historical DEB has no pathname-based pre-invoke hook.
// A cooperative source authenticates the canonical preparation path itself.
func (h *nativeUpdateHandoff) holdHistoricalDEBArchive(ctx context.Context, original *os.File) (*os.File, error) {
	if !nativeUpdateHistoricalDEBRelations(h.plan) {
		return nil, nil
	}
	snapshot, err := sealNativeDEBArchive(ctx, original, h.plan.Candidate.Artifact)
	if err != nil {
		return nil, err
	}
	h.debArchiveOperand = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), snapshot.Fd())
	return snapshot, nil
}

// The authenticated callbacks run while the original manager and sealed
// operand are both live. Other package operations retain their original argv.
func verifyNativeUpdateDEBArguments(managerPID int, operand string) error {
	args, err := debInstallProcessArgs(managerPID)
	if err != nil || !slices.Equal(args, []string{"/usr/bin/dpkg", "--install", operand}) {
		return errors.Join(errors.New("Debian update manager arguments differ from the sealed archive dispatch"), err)
	}
	return nil
}

func (h *nativeUpdateHandoff) run(ctx context.Context, packagePath string) (result error) {
	if h.plan.Format == packageFormatRPM {
		return errors.New("RPM native transaction guard is not admitted")
	}
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	path := "/usr/bin/dpkg"
	args := []string{"--install", packagePath}
	if h.plan.Format == packageFormatRPM {
		path = "/usr/bin/rpm"
		args = []string{"--upgrade", packagePath}
	}
	if err := validateResolvedFirewallExecutable(path); err != nil {
		return err
	}
	installer, err := holdNativeUpdateInstaller(path)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, installer.Close()) }()
	expectedPath := filepath.Join(nativeUpdateRoot, "preparation-"+h.execution.PreparationSHA256, "candidate", h.plan.Candidate.Artifact.Filename)
	if packagePath != expectedPath {
		return errors.New("native archive path differs from retained preparation")
	}
	parent, err := openNativeUpdateDirectory(filepath.Dir(expectedPath))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(parent)) }()
	archive, err := parent.root.OpenFile(h.plan.Candidate.Artifact.Filename, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, archive.Close()) }()
	if err := verifySecurePackageForInstallation(archive, packagePath, h.plan.Candidate.Artifact, 0); err != nil {
		return err
	}
	snapshot, err := h.holdHistoricalDEBArchive(ctx, archive)
	if err != nil {
		return err
	}
	if snapshot != nil {
		// Keep the signed operand stable through the last reader and dpkg exit.
		defer func() { result = errors.Join(result, snapshot.Close()) }()
		args[1] = h.debArchiveOperand
	}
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
	if snapshot != nil {
		predecessor, err := h.holdHistoricalDEBPredecessor(ctx, snapshot)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, predecessor.backend.close()) }()
		h.debPredecessor = predecessor
	}
	if err := nativeUpdateValidateAuthority(h.directory, h.digest, h.armed, false); err != nil {
		return err
	}
	if h.execution.SourceExecutableFence != "" {
		if err := revalidateHistoricalDEBThreatList(ctx, h.plan, h.monitor); err != nil {
			return err
		}
		if err := nativeUpdateWrite(h.directory, "native-dispatch-intent.json", nativeUpdateDispatchIntent{"syswarden-native-dispatch-intent/v1", h.digest, h.armedSHA}); err != nil {
			return err
		}
	}
	if err := installer.Validate(); err != nil {
		return err
	}
	// The historical dispatch intent can require a durable write. Re-read the
	// selected policy and its preservation watch at the actual process boundary.
	if err := revalidateHistoricalDEBThreatList(ctx, h.plan, h.monitor); err != nil {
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
		observeErr = nativeUpdateWrite(h.directory, "native-started.json", nativeUpdateStarted{"syswarden-native-update-started/v1", h.digest, native})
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
	phases, _ := nativeUpdatePhases(h.plan.Format, h.plan.SourceContract)
	if h.phases != len(phases) {
		serviceErr = errors.Join(serviceErr, errors.New("native update did not acknowledge every exact lifecycle phase"))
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
	if allErr == nil && exit == 0 {
		allErr = h.debPredecessor.verifyCandidateExit(ctx, native, command.ProcessState.Pid())
	}
	record := nativeUpdateNativeResult{"syswarden-native-update-result/v1", h.digest, native, exit, allErr == nil && exit == 0, apkTransitionDigest(outputRaw)}
	recordErr := nativeUpdateWrite(h.directory, "native-result.json", record)
	if h.plan.Format == packageFormatDEB && exit > 0 && exit <= 255 && outputErr == nil && recordErr == nil {
		return errors.Join(nativeUpdateDPKGExitDiagnostic(h.digest, exit), allErr)
	}
	return errors.Join(allErr, recordErr)
}

// NativeUpdateHook grants no standalone mutation authority. Only the original
// live coordinator can acknowledge exact kernel-authenticated native ancestry.
func NativeUpdateHook(ctx context.Context, digest, phase string) (result error) {
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	if !validSHA256(digest) || (phase != "pre-install" && phase != "post-install" && phase != "pre-remove" && phase != "post-remove") {
		return errors.New("native hook execution or phase is invalid")
	}
	bounded, stop := context.WithTimeout(ctx, apkNativeHookTimeout)
	defer stop()
	d, err := openNativeUpdateDirectory(filepath.Join(nativeUpdateRoot, "execution-"+digest))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(d)) }()
	var armed nativeUpdateArmed
	raw, err := nativeUpdateRead(d, "armed.json", &armed)
	if err != nil {
		return err
	}
	if armed.Schema != nativeUpdateHandoffSchema || armed.ExecutionSHA256 != digest {
		return errors.New("native hook armed contract differs")
	}
	if err := nativeUpdateValidateAuthority(d, digest, armed, true); err != nil {
		return err
	}
	self, err := observeAPKNativeProcess(bounded, os.Getpid())
	if err != nil || self.Executable != armed.Helper {
		return errors.New("native hook executable is not the retained candidate")
	}
	if err := verifyNativeUpdateCoordinator(bounded, d, armed, phase); err != nil {
		return errors.Join(errors.New("native hook original coordinator is unavailable"), err)
	}
	socket := fmt.Sprintf("/proc/self/fd/%d/%s", d.fd, nativeUpdateSocket)
	dialer := net.Dialer{Timeout: apkNativeHookTimeout}
	connection, err := dialer.DialContext(bounded, "unixpacket", socket)
	if err != nil {
		return err
	}
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		return errors.Join(errors.New("native hook requires credential transport"), connection.Close())
	}
	defer func() { result = errors.Join(result, conn.Close()) }()
	stopped := context.AfterFunc(bounded, func() { _ = conn.Close() })
	defer stopped()
	if err := configureAPKHookConnection(conn); err != nil {
		return err
	}
	packet := apkNativeHookPacket{nativeUpdateHandoffSchema, digest, apkTransitionDigest(raw), phase, "request"}
	if err := writeAPKHookPacket(conn, packet); err != nil {
		return err
	}
	response, cred, err := readAPKHookPacket(conn)
	if err != nil {
		return err
	}
	packet.Status = "continue"
	if response != packet || cred.Uid != 0 || cred.Gid != 0 || int(cred.Pid) != armed.Coordinator.PID {
		return errors.New("native hook acknowledgment is not original coordinator authority")
	}
	if err := verifyNativeUpdateCoordinator(bounded, d, armed, phase); err != nil {
		return errors.New("native coordinator changed during acknowledgment")
	}
	return bounded.Err()
}
