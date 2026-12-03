//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The fixed disposable bootstrap must call this before native exec, while the
// parent supervisor owns the matching readiness and permission pipe endpoints.
// Parent/source authentication and retained runtime admission are supplied by
// the operation launcher. This is not an independent public native entry point.
func execAPKRemovalFamilyChildProfile(ctx context.Context, parent apkNativeProcess, file *os.File, expected nativeActivationRuntimeFile, selected, profile string, repositories *os.File, binding *apkRemovalRepositoryBinding) error {
	switch profile {
	case "":
		if repositories != nil || binding != nil {
			return errors.New("APK legacy family child cannot inherit repository custody")
		}
	case apkRemovalNativeLockStopProfile:
		if repositories == nil || repositories.Fd() != apkRemovalRepositoryFD || binding == nil {
			return errors.New("APK guarded family child lacks its original repository descriptor")
		}
		if err := attestAPKRemovalRepositoryDescriptor(repositories.Fd(), *binding, unix.FD_CLOEXEC); err != nil {
			return err
		}
	default:
		return errors.New("APK family child profile is unsupported")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if ctx == nil || parent.PID <= 1 || os.Getppid() != parent.PID {
		return errors.New("APK family child lacks its original supervisor")
	}
	if err := attestAPKRemovalChildExecutable(file, expected); err != nil {
		return err
	}
	verifyParent := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		actual, err := observeAPKNativeProcess(ctx, parent.PID)
		if err != nil || actual != parent || os.Getppid() != parent.PID {
			return errors.Join(errors.New("APK family child supervisor changed"), err)
		}
		var signal int32
		_, _, errno := unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_PDEATHSIG, uintptr(unsafe.Pointer(&signal)), 0, 0, 0, 0) // #nosec G103 -- Synchronous kernel write to a live Linux int32.
		runtime.KeepAlive(&signal)
		if errno != 0 || signal != int32(syscall.SIGKILL) {
			return errors.Join(errors.New("APK family child parent-death protection is unavailable"), errno)
		}
		return nil
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return err
	}
	if err := verifyParent(); err != nil {
		return err
	}
	if err := installAPKRemovalFamilyFilter(); err != nil {
		return err
	}
	ready, err := apkRemovalFamilyControlPipe(3, true)
	if err != nil {
		return err
	}
	defer ready.Close()
	gate, err := apkRemovalFamilyControlPipe(4, false)
	if err != nil {
		return err
	}
	defer gate.Close()
	deadline := time.Now().Add(3 * time.Second)
	if original, ok := ctx.Deadline(); ok && original.Before(deadline) {
		deadline = original
	}
	if err := ready.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if err := gate.SetReadDeadline(deadline); err != nil {
		return err
	}
	if n, err := ready.Write([]byte{'R'}); err != nil || n != 1 {
		return errors.Join(errors.New("APK family bootstrap readiness failed"), err)
	}
	if err := ready.Close(); err != nil {
		return err
	}
	if err := unix.Kill(os.Getpid(), unix.SIGSTOP); err != nil {
		return err
	}
	// SIGSTOP delivery across runtime threads is asynchronous. Only a distinct
	// exact gate byte after complete seizure permits further user instructions.
	var permission [1]byte
	if _, err := io.ReadFull(gate, permission[:]); err != nil || permission[0] != 'G' {
		return errors.Join(errors.New("APK family bootstrap custody was not granted"), err)
	}
	if err := gate.Close(); err != nil {
		return err
	}
	if err := verifyParent(); err != nil {
		return err
	}
	if profile == apkRemovalNativeLockStopProfile {
		return execAPKRemovalStoppedChild(ctx, parent, file, expected, selected, repositories, *binding)
	}
	return execAPKRemovalChild(ctx, parent, file, expected, selected)
}

func apkRemovalFamilyControlPipe(fd int, write bool) (_ *os.File, result error) {
	if fd != 3 && fd != 4 {
		return nil, errors.New("APK family control descriptor role is invalid")
	}
	var file *os.File
	defer func() {
		if result != nil {
			if file != nil {
				result = errors.Join(result, file.Close())
			} else {
				result = errors.Join(result, unix.Close(fd))
			}
		}
	}()
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, err
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	mode := unix.O_RDONLY
	if write {
		mode = unix.O_WRONLY
	}
	if err != nil || info.Mode&unix.S_IFMT != unix.S_IFIFO || flags&unix.O_ACCMODE != mode {
		return nil, errors.Join(errors.New("APK family control pipe has the wrong direction or type"), err)
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	file = os.NewFile(uintptr(fd), "apk-family-bootstrap-control")
	if file == nil {
		return nil, errors.New("APK family control pipe is unavailable")
	}
	return file, nil
}
