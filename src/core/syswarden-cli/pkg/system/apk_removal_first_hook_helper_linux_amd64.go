//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func validateAPKRemovalFirstHookBinding(value apkRemovalFirstHookBinding) error {
	i, p := value.Intent, value.Plan
	if i.Repositories == nil || !i.Repositories.valid() || p.Repositories == nil || *p.Repositories != *i.Repositories || p.Warnings == nil || len(p.Warnings) != 0 {
		return errors.New("APK first-hook binding requires the original sealed repositories and an empty warning plan")
	}
	raw, err := apkExecutionJSON(i)
	gate, gateErr := apkRemovalFirstHookGateBytes(i.Supervisor.PID)
	digest, planErr := apkRemovalBarrierPlanDigest(p)
	if err != nil || gateErr != nil || planErr != nil || value.Schema != apkRemovalFirstHookBindingSchema || i.Schema != apkRemovalFirstHookIntentSchema || !validSHA256(i.Challenge) || !validSHA256(i.ScopeSHA256) || i.DeadlineBootNano <= 0 || value.IntentSHA256 != apkTransitionDigest(raw) || value.PlanSHA256 != digest || i.GatePath != apkTransitionGateDirectory+"/"+apkRemovalGateName || !bytes.Equal(i.GateContent, gate) || i.BindingPath != apkRemovalFirstHookRoot+"/binding.json" || i.SocketPath != apkRemovalFirstHookRoot+"/hook.sock" || !validSHA256(i.HooksBeforeSHA256) || p.Supervisor != i.Supervisor || p.Native != i.Native || p.Helper != i.Supervisor.Executable || p.Helper != i.Keeper.Executable || i.Supervisor.ParentPID != i.Keeper.PID || i.Native.ParentPID != i.Supervisor.PID || p.SnapshotSHA256 != i.SnapshotSHA256 || p.Gate.Path != i.GatePath || !bytes.Equal(p.Gate.Content, gate) || p.Gate.Identity.Mode != 0100755 || p.Gate.Identity.UID != 0 || p.Gate.Identity.GID != 0 || p.Gate.Identity.Links != 1 || !validSHA256(p.RuntimeSHA256) || !validSHA256(p.StartupSHA256) {
		return errors.Join(errors.New("APK first-hook binding differs from its exact original generation"), err, gateErr, planErr)
	}
	return nil
}

func readAPKRemovalFirstHookBinding(ctx context.Context) (value apkRemovalFirstHookBinding, raw []byte, result error) {
	d, err := openExistingPinnedServiceDirectory(apkRemovalFirstHookRoot)
	if err != nil {
		return value, nil, err
	}
	defer func() { result = errors.Join(result, d.file.Close(), d.root.Close()) }()
	if err := attestRetainedDirectoryParent(apkRemovalFirstHookRoot, d, false); err != nil {
		return value, nil, err
	}
	f, err := d.root.OpenFile("binding.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return value, nil, err
	}
	defer func() { result = errors.Join(result, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return value, nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Mode != unix.S_IFREG|0400 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > apkRemovalDispatchPacketLimit {
		return value, nil, errors.New("APK first-hook binding is not protected bounded data")
	}
	before := apkTransitionStat(st)
	raw, err = io.ReadAll(io.NewSectionReader(f, 0, info.Size()))
	if err != nil {
		return value, nil, err
	}
	if err = decodeAPKTransitionJSON(raw, &value); err != nil {
		return value, nil, err
	}
	canonical, err := apkExecutionJSON(value)
	if err != nil || !bytes.Equal(canonical, raw) {
		return value, nil, errors.Join(errors.New("APK first-hook binding is noncanonical"), err)
	}
	after, err := f.Stat()
	named, namedErr := d.root.Lstat("binding.json")
	if err != nil || namedErr != nil || !os.SameFile(after, named) || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != before {
		return value, nil, errors.Join(errors.New("APK first-hook binding changed during observation"), err, namedErr)
	}
	return value, raw, errors.Join(validateAPKRemovalFirstHookBinding(value), ctx.Err())
}

// RunAPKRemovalFirstHook is reached only through the fixed hidden interpreter
// command. Its arguments and binding file grant no mutation or hook ACK. The
// actual original native parent, traced source image and credentialed channel
// must all agree before this helper sends its observation and remains blocked.
func RunAPKRemovalFirstHook(parent context.Context, gate, phase string) (result error) {
	if parent == nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 || gate != apkRemovalFirstHookGateArgument || phase != "pre-commit" {
		return errors.New("APK first-hook helper requires the exact root pre-commit entry")
	}
	initial, cancelInitial := context.WithTimeout(parent, 10*time.Second)
	defer cancelInitial()
	binding, raw, err := readAPKRemovalFirstHookBinding(initial)
	if err != nil {
		return err
	}
	plan := binding.Plan
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		return err
	}
	remaining, err := apkRemovalPreparationRemainingAt(apkRemovalPreparationRecord{DeadlineBootNano: binding.Intent.DeadlineBootNano}, now, 0)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, remaining)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := bindAPKRemovalHookParent(ctx, plan.Native, plan.Helper); err != nil {
		return err
	}
	task, err := readAPKRemovalFamilyTask(os.Getpid())
	if err != nil {
		return err
	}
	tracer, err := readAPKRemovalFamilyTask(task.Tracer)
	if err != nil || tracer.TGID != plan.Supervisor.PID || task.Parent != plan.Native.PID || task.NoNewPrivs != 1 || task.Seccomp != 2 || task.Filters != 1 {
		return errors.Join(errors.New("APK first-hook helper lacks original traced containment"), err)
	}
	if err := checkAPKRemovalFirstHookGate(ctx, os.Getpid(), plan.Supervisor.PID, &plan); err != nil {
		return err
	}
	fd, err := unix.PidfdOpen(plan.Native.PID, 0)
	if err != nil {
		return err
	}
	nativeHandle := os.NewFile(uintptr(fd), "apk-first-hook-original-native")
	defer nativeHandle.Close()
	if err := validateAPKRemovalProcessHandle(ctx, nativeHandle, plan.Native); err != nil {
		return err
	}
	// An EOF, rejected packet or timeout is never permission to return to APK.
	// Kill only the exact bound parent; its retained pidfd and original tracer
	// prevent a numeric-PID substitute and hold process exit before APK proceeds.
	defer func() {
		// The mandatory final check must still observe the original handle
		// after work cancellation. It has only the nonblocking syscall cap.
		exited, e := apkRemovalLockOwnerExited(context.WithoutCancel(ctx), nativeHandle)
		if e != nil || !exited {
			result = errors.Join(result, unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0), e)
		}
	}()
	dialer := net.Dialer{}
	connection, err := dialer.DialContext(ctx, "unixpacket", binding.Intent.SocketPath)
	if err != nil {
		return err
	}
	defer connection.Close()
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		return errors.New("APK first-hook original channel is not Unix seqpacket")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var credentials *unix.Ucred
	var credentialErr error
	if err := rawConn.Control(func(fd uintptr) {
		credentials, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credentialErr != nil || credentials == nil || int(credentials.Pid) != binding.Intent.Keeper.PID || credentials.Uid != 0 || credentials.Gid != 0 {
		return errors.Join(errors.New("APK first-hook socket was not created by the original keeper"), credentialErr)
	}
	keeper, err := observeAPKNativeProcess(ctx, binding.Intent.Keeper.PID)
	if err != nil || keeper != binding.Intent.Keeper {
		return errors.Join(errors.New("APK first-hook socket keeper changed"), err)
	}
	if err := configureAPKHookConnection(conn); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); !ok {
		return errors.New("APK first-hook original deadline is unavailable")
	} else if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if err := writeAPKHookPacket(conn, apkNativeHookPacket{Schema: apkRemovalHookObservationSchema, PlanSHA256: binding.PlanSHA256, HandoffSHA256: apkTransitionDigest(raw), Phase: "pre-commit", Status: "request"}); err != nil {
		return err
	}
	var forbidden [1]byte
	_, err = conn.Read(forbidden[:])
	return errors.Join(errors.New("APK first-hook never acknowledges or releases the original native transaction"), err)
}
