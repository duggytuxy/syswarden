//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// The caller holds the original pidfd and independently establishes its live
// or stopped phase. pidfd_getfd returns a new close-on-exec duplicate, so the
// native descriptor flags are checked through kernel fdinfo on both sides.
func checkAPKRemovalProcessRepositories(ctx context.Context, pid, handle int, binding apkRemovalRepositoryBinding) error {
	if ctx == nil || !binding.valid() || handle < 0 || pid <= 1 {
		return errors.New("APK repositories observation lacks its original binding and process handle")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	target, _, err := apkRemovalFamilyPidfdTarget(handle)
	if err != nil || target != pid {
		return errors.Join(errors.New("APK repositories process handle differs from the original"), err)
	}
	before, err := readAPKRemovalKeeperStopProc(pid, "fdinfo/8", 4096)
	if err != nil || !apkRemovalNativeFDFlags(string(before), unix.O_RDONLY) {
		return errors.Join(errors.New("APK inherited repositories descriptor is missing or has unexpected flags"), err)
	}
	fd, err := unix.PidfdGetfd(handle, binding.Descriptor, 0)
	if err != nil {
		return errors.Join(errors.New("APK repositories descriptor cannot be retained from the original process"), err)
	}
	if err := errors.Join(attestAPKRemovalRepositoryDescriptor(uintptr(fd), binding, unix.FD_CLOEXEC), unix.Close(fd)); err != nil {
		return errors.Join(errors.New("APK inherited repositories descriptor differs from the original sealed object"), err)
	}
	after, err := readAPKRemovalKeeperStopProc(pid, "fdinfo/8", 4096)
	if err != nil || !bytes.Equal(before, after) {
		return errors.Join(errors.New("APK inherited repositories descriptor changed during observation"), err)
	}
	target, _, err = apkRemovalFamilyPidfdTarget(handle)
	if err != nil || target != pid {
		return errors.Join(errors.New("APK repositories process handle changed during observation"), err)
	}
	return ctx.Err()
}

func (b *apkRemovalFamilyLockBoundary) checkNativeRepositories(ctx context.Context, handle int) error {
	if b == nil || b.owner != b || b.closed || b.family == nil || b.repositories == nil || b.repositories.family != b.family {
		return errors.New("APK native repositories lost their original supervisor and family")
	}
	if err := b.repositories.check(ctx, b.supervisor); err != nil {
		return err
	}
	return checkAPKRemovalProcessRepositories(ctx, b.native.PID, handle, b.repositories.binding)
}

// At the genuine helper's EXEC stop the new image has run no instructions.
// It may inherit standard I/O and the original sealed empty FD8. A helper
// whose launcher already closed FD8 is equally harmless. Do not close or
// inspect a guessed runtime descriptor after the process starts running.
func checkAPKRemovalHelperInheritedRepositories(ctx context.Context, pid, handle int, binding apkRemovalRepositoryBinding) (result error) {
	target, _, err := apkRemovalFamilyPidfdTarget(handle)
	if err != nil || target != pid || !binding.valid() {
		return errors.Join(errors.New("APK first-hook inherited descriptor inventory lacks original custody"), err)
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	mount, err := activationCronieRootMount(proc)
	if err != nil {
		return err
	}
	anchor, err := proc.Open(".")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, anchor.Close()) }()
	names, err := readAPKRemovalFirstHookDescriptorNames(anchor, pid, mount)
	if err != nil {
		return err
	}
	for _, name := range names {
		switch name {
		case "0", "1", "2":
		case "8":
			if err := checkAPKRemovalProcessRepositories(ctx, pid, handle, binding); err != nil {
				return err
			}
		default:
			return errors.New("APK first-hook inherited an unexpected descriptor at its original exec stop")
		}
	}
	return ctx.Err()
}

func readAPKRemovalFirstHookDescriptorNames(root *os.File, pid int, mount uint64) (_ []string, result error) {
	pidName := strconv.Itoa(pid)
	process, err := openAPKRemovalFirstHookProcDirectory(root, pidName, mount)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, process.Close()) }()
	directory, err := openAPKRemovalFirstHookProcDirectory(process, "fd", mount)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	names, err := directory.Readdirnames(5)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := errors.Join(checkActivationCronieProcDirectory(process, "fd", directory, mount), checkActivationCronieProcDirectory(root, pidName, process, mount)); err != nil {
		return nil, err
	}
	return names, nil
}
