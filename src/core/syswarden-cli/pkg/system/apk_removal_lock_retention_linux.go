//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Retain the same open file description as the original child's native flock.
// Opening /proc/PID/fd/N normally would create a separate description instead.
// The returned descriptor is owned by the caller and must only be closed, never
// explicitly unlocked: LOCK_UN would also release the native process's lock.
//
// This preserves a reference when the child closes its descriptor or exits. It
// does not prevent that child or another duplicate from explicitly unlocking.
// Independently admitted native/runtime semantics and a refusal-capable barrier
// remain necessary; possession of this descriptor never authorizes an erase.
func retainAPKRemovalNativeLock(ctx context.Context, host string, native apkNativeProcess, expected *apkDatabaseLockProposal) (kept *os.File, observed apkRemovalDescriptorLockObservation, result error) {
	var empty apkRemovalDescriptorLockObservation
	if ctx == nil || expected == nil || native.ParentPID != os.Getpid() {
		return nil, empty, errors.New("APK lock retention requires the original child and independent lock binding")
	}
	pidfd, err := unix.PidfdOpen(native.PID, 0)
	if err != nil {
		return nil, empty, err
	}
	handle := os.NewFile(uintptr(pidfd), "apk-original-native-process")
	defer func() {
		result = errors.Join(result, handle.Close())
		if result != nil && kept != nil {
			result = errors.Join(result, kept.Close())
			kept, observed = nil, empty
		}
	}()
	return retainAPKRemovalNativeLockHandle(ctx, host, native, expected, handle)
}

// The caller must first establish its original process lineage. This helper
// binds retention to a supplied kernel process handle and never opens a new
// handle from a numeric PID. It does not confer native execution authority.
func retainAPKRemovalNativeLockHandle(ctx context.Context, host string, native apkNativeProcess, expected *apkDatabaseLockProposal, handle *os.File) (kept *os.File, observed apkRemovalDescriptorLockObservation, result error) {
	var empty apkRemovalDescriptorLockObservation
	if expected == nil {
		return nil, empty, errors.New("APK lock retention lacks its original lock binding")
	}
	if err := validateAPKRemovalProcessHandle(ctx, handle, native); err != nil {
		return nil, empty, err
	}
	before, err := observeAPKRemovalDescriptorFlock(ctx, host, native, expected)
	if err != nil {
		return nil, empty, err
	}
	number, err := strconv.Atoi(before.Descriptor)
	if err != nil || number < 0 || strconv.Itoa(number) != before.Descriptor {
		return nil, empty, errors.New("APK native lock descriptor is not canonical")
	}
	var retained *os.File
	defer func() {
		if result != nil {
			if retained != nil {
				result = errors.Join(result, retained.Close())
			}
			kept, observed = nil, empty
		}
	}()
	// Recheck the original generation after binding the kernel process handle.
	current, err := observeAPKNativeProcess(ctx, native.PID)
	if err != nil || current != native {
		return nil, empty, errors.Join(errors.New("APK child changed before descriptor retention"), err)
	}
	duplicate, err := unix.PidfdGetfd(int(handle.Fd()), number, 0)
	if err != nil {
		return nil, empty, fmt.Errorf("retain exact native lock description: %w", err)
	}
	retained = os.NewFile(uintptr(duplicate), "apk-native-lock-reference")
	if retained == nil {
		return nil, empty, errors.Join(errors.New("APK native lock reference is unavailable"), unix.Close(duplicate))
	}
	info, err := retained.Stat()
	if err != nil {
		return nil, empty, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || apkTransitionStat(st) != expected.Lock {
		return nil, empty, errors.New("APK retained lock inode or metadata differs")
	}
	flags, err := unix.FcntlInt(retained.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		return nil, empty, errors.Join(errors.New("APK retained lock descriptor is not close-on-exec"), err)
	}
	mount, err := openRCWireGuardMutexMount(retained)
	if err != nil || mount != before.MountID {
		return nil, empty, errors.Join(errors.New("APK retained lock mount differs"), err)
	}
	self, err := os.OpenRoot("/proc/self")
	if err != nil {
		return nil, empty, err
	}
	raw, readErr := readBoundedFirewallRemovalProcFile(self, "fdinfo/"+strconv.Itoa(duplicate), 4096)
	closeErr := self.Close()
	if readErr != nil || closeErr != nil {
		return nil, empty, errors.Join(readErr, closeErr)
	}
	device, err := parseAPKRemovalDescriptorFlock(raw, native.PID, expected.Lock.Inode, mount)
	if err != nil || device != before.KernelDevice {
		return nil, empty, errors.Join(errors.New("APK retained description lacks the original child's flock"), err)
	}
	after, err := observeAPKRemovalDescriptorFlock(ctx, host, native, expected)
	if err != nil || before != after {
		return nil, empty, errors.Join(errors.New("APK native descriptor changed during retention"), err)
	}
	if err := validateAPKRemovalProcessHandle(ctx, handle, native); err != nil {
		return nil, empty, err
	}
	return retained, after, nil
}
