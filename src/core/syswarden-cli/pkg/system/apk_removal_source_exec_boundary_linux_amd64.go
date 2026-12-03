//go:build linux && amd64

package system

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func observeAPKRemovalSourceExecImages() ([]apkTransitionIdentity, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	images := make([]apkTransitionIdentity, 0, 3)
	for _, name := range []string{"opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-tui", "opt/syswarden/bin/syswarden-core"} {
		info, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) && name != "opt/syswarden/bin/syswarden-cli" {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.Join(errors.New("APK exec cannot classify a fixed installed image"), err)
		}
		images = append(images, apkTransitionStat(info.Sys().(*syscall.Stat_t)))
	}
	return images, nil
}

func observeAPKRemovalSourceExecStandard(installed []apkTransitionIdentity) (standard [3]unix.Stat_t, result error) {
	for fd := range standard {
		if err := unix.Fstat(fd, &standard[fd]); err != nil {
			return standard, err
		}
		for _, image := range installed {
			if standard[fd].Dev == image.Device && standard[fd].Ino == image.Inode {
				return standard, errors.New("APK source exec standard descriptor aliases an installed payload image")
			}
		}
	}
	return standard, nil
}

// The caller has completed source, context and namespace checks and holds its
// OS thread. After close_range succeeds this function never returns: only the
// exact descriptor exec or exit_group(125) may follow. It neither runs defers
// nor lets the original CLI continue on a private descriptor table.
func execAPKRemovalSourceReserved(reserved []*os.File, installed []apkTransitionIdentity, argv, env []string) error {
	if len(reserved) != 9 || len(installed) == 0 {
		return errors.New("APK irreversible source exec lacks its fixed bounded inputs")
	}
	for i, file := range reserved {
		if file == nil || file.Fd() != uintptr(apkRemovalSourceExecFirstFD+i) {
			return errors.New("APK irreversible source exec lost a reserved descriptor")
		}
	}
	path, err := syscall.BytePtrFromString("/proc/self/fd/64")
	if err != nil {
		return err
	}
	args, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	environment, err := syscall.SlicePtrFromStrings(env)
	if err != nil {
		return err
	}
	standard, err := observeAPKRemovalSourceExecStandard(installed)
	if err != nil {
		return err
	}
	errno := commitAPKRemovalSourceExec(path, &args[0], &environment[0], &standard)
	runtime.KeepAlive(path)
	runtime.KeepAlive(args)
	runtime.KeepAlive(environment)
	runtime.KeepAlive(reserved)
	return errno
}

// No allocations, context callbacks, normal errors, deferred cleanup, stack
// growth or asynchronous Go preemption follow successful descriptor isolation.
// A returned errno means close_range refused before the irreversible boundary.
//
//go:nosplit
func commitAPKRemovalSourceExec(path *byte, args, environment **byte, standard *[3]unix.Stat_t) unix.Errno {
	_, _, errno := unix.RawSyscall6(unix.SYS_CLOSE_RANGE, 3, uintptr(^uint32(0)), unix.CLOSE_RANGE_CLOEXEC|unix.CLOSE_RANGE_UNSHARE, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	for fd := range standard {
		var observed unix.Stat_t
		_, _, errno = unix.RawSyscall(unix.SYS_FSTAT, uintptr(fd), uintptr(unsafe.Pointer(&observed)), 0) // #nosec G103 -- Synchronous fixed kernel metadata buffer on the retained thread.
		if errno != 0 || observed.Dev != standard[fd].Dev || observed.Ino != standard[fd].Ino || observed.Mode != standard[fd].Mode {
			apkRemovalSourceExecFatal()
		}
	}
	for i := 0; i < 9; i++ {
		_, _, errno = unix.RawSyscall(unix.SYS_FCNTL, uintptr(apkRemovalSourceExecFirstFD+i), unix.F_SETFD, 0)
		if errno != 0 {
			apkRemovalSourceExecFatal()
		}
	}
	_, _, _ = unix.RawSyscall(unix.SYS_EXECVE, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(args)), uintptr(unsafe.Pointer(environment))) // #nosec G103 -- Precomputed exact descriptor path and bounded argument vectors.
	for {
		apkRemovalSourceExecFatal()
	}
}

// The caller reports retained-backup and exit125 semantics before handoff.
// No I/O follows failed exec: even O_NONBLOCK regular-file writes can block.
//
//go:nosplit
func apkRemovalSourceExecFatal() {
	for {
		_, _, _ = unix.RawSyscall(unix.SYS_EXIT_GROUP, 125, 0, 0)
	}
}
