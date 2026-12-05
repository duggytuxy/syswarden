//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The disposable hook caller holds its OS thread throughout this call and its
// remaining work, then exits. Linux clears parent-death protection on fork, so
// the native child's protection alone cannot contain its hook process. This
// binds only this exact hook to its native parent, not arbitrary descendants.
// It does not authenticate a hook request or authorize package mutation.
func bindAPKRemovalHookParent(ctx context.Context, native apkNativeProcess, helper nativeActivationRuntimeFile) error {
	if ctx == nil || ctx.Err() != nil || native.PID <= 1 || native.Start == 0 ||
		os.Getppid() != native.PID || !validSHA256(native.Executable.SHA256) || !validSHA256(helper.SHA256) {
		return errors.New("APK removal hook requires its exact live native parent and retained helper image")
	}
	verifyPair := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if os.Getppid() != native.PID {
			return errors.New("APK removal hook native parent changed")
		}
		parent, err := observeAPKNativeProcess(ctx, native.PID)
		if err != nil || parent != native {
			return errors.Join(errors.New("APK removal hook native identity changed"), err)
		}
		self, err := observeAPKNativeProcess(ctx, os.Getpid())
		if err != nil || self.ParentPID != native.PID || self.Executable != helper {
			return errors.Join(errors.New("APK removal hook is not the independently retained helper"), err)
		}
		return ctx.Err()
	}
	if err := verifyPair(); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0); err != nil {
		return err
	}
	var signal int32
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, unix.PR_GET_PDEATHSIG, uintptr(unsafe.Pointer(&signal)), 0, 0, 0, 0) // #nosec G103 -- The synchronous syscall pins this Linux int32 until the immediate kernel write completes.
	if errno != 0 || signal != int32(syscall.SIGKILL) {
		return errors.Join(errors.New("APK removal hook parent-death protection is unavailable"), errno)
	}
	// Recheck after registration, including the full executable identities.
	// If the original parent already died, an unchanged numeric PID is not enough.
	return verifyPair()
}
