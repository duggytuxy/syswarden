//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func loggingCorePID(ctx context.Context) (int, error) {
	raw, err := nativeUpdateReadCommand(ctx, "/usr/bin/systemctl", "show", "--property=MainPID", "--value", "syswarden-core.service")
	if err != nil {
		return 0, err
	}
	value := strings.TrimSuffix(string(raw), "\n")
	pid, err := strconv.Atoi(value)
	if err != nil || pid < 0 || strconv.Itoa(pid) != value {
		return 0, errors.New("invalid live Core MainPID")
	}
	return pid, nil
}

func currentCandidateLoggingSocket(ctx context.Context, expected string) (_ bool, result error) {
	pid, err := loggingCorePID(ctx)
	if err != nil || pid <= 1 {
		return false, err
	}
	handle, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, unix.Close(handle)) }()
	core, err := observeAPKNativeProcess(ctx, pid)
	if err != nil || core.Executable.SHA256 != expected {
		return false, err
	}
	installed, err := os.Lstat("/" + nativeActivationCorePath)
	if err != nil {
		return false, err
	}
	if !installed.Mode().IsRegular() || apkTransitionStat(installed.Sys().(*syscall.Stat_t)) != core.Executable.Identity {
		return false, nil
	}
	parent, err := openAttestedRemovalParent(historicalLoggingSocket, 0, 0)
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(parent)) }()
	node, err := unix.Openat(parent.fd, "syswarden.sock", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, unix.Close(node)) }()
	var want unix.Stat_t
	if err := unix.Fstat(node, &want); err != nil {
		return false, err
	}
	if want.Mode&unix.S_IFMT != unix.S_IFSOCK || want.Uid != 0 || want.Nlink != 1 {
		return false, nil
	}
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	fds, err := proc.Open(strconv.Itoa(pid) + "/fd")
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, fds.Close()) }()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(fds.Fd()), &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return false, errors.Join(errors.New("Core socket observation requires procfs"), err)
	}
	var run unix.Stat_t
	if err := unix.Fstat(parent.fd, &run); err != nil {
		return false, err
	}
	owned, err := processHoldsLoggingEndpoint(ctx, handle, fds, want, run)
	if err != nil || !owned {
		return false, err
	}
	now, err := loggingCorePID(ctx)
	if err != nil || now != pid {
		return false, err
	}
	confirmed, err := observeAPKNativeProcess(ctx, now)
	if err != nil || confirmed != core {
		return false, err
	}
	var current unix.Stat_t
	if err := unix.Fstatat(parent.fd, "syswarden.sock", &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false, err
	}
	if err := attestRetainedDirectoryParent("/run", parent, false); err != nil {
		return false, err
	}
	return current.Dev == want.Dev && current.Ino == want.Ino && current.Nlink == 1, ctx.Err()
}

// The candidate retains both its exclusively bound datagram listener and an
// O_PATH reference used by Stop to retire the filesystem node. These are two
// different inodes. SIOCUNIXFILE returns the actual filesystem node bound by
// the listener, even if a different socket appeared at the same pathname.
func processHoldsLoggingEndpoint(ctx context.Context, handle int, fds *os.File, want, run unix.Stat_t) (bool, error) {
	names, err := fds.Readdirnames(4097)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 4096 {
		return false, errors.Join(errors.New("Core descriptor inventory is unavailable or excessive"), err)
	}
	var pinned, bound bool
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		number, err := strconv.Atoi(name)
		if err != nil || number < 0 || strconv.Itoa(number) != name {
			return false, errors.New("invalid Core descriptor number")
		}
		var before unix.Stat_t
		err = unix.Fstatat(int(fds.Fd()), name, &before, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return false, err
		}
		if before.Mode&unix.S_IFMT != unix.S_IFSOCK {
			continue
		}
		fd, err := unix.PidfdGetfd(handle, number, 0)
		if errors.Is(err, unix.EBADF) {
			continue
		}
		if err != nil {
			return false, err
		}
		path, listener, inspectErr := loggingEndpointDescriptor(fd, int(fds.Fd()), want, run)
		if err := errors.Join(inspectErr, unix.Close(fd)); err != nil {
			return false, err
		}
		pinned = pinned || path
		bound = bound || listener
		if pinned && bound {
			return true, nil
		}
	}
	return false, nil
}

func loggingEndpointDescriptor(fd, dirFD int, want, run unix.Stat_t) (bool, bool, error) {
	if fd < 0 {
		return false, false, unix.EBADF
	}
	var held unix.Stat_t
	if err := unix.Fstat(fd, &held); err != nil {
		return false, false, err
	}
	if held.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return false, false, nil
	}
	if held.Dev == want.Dev && held.Ino == want.Ino {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		return flags&unix.O_PATH != 0, false, err
	}
	domain, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if errors.Is(err, unix.EBADF) || errors.Is(err, unix.ENOTSOCK) {
		return false, false, nil
	}
	if err != nil || domain != unix.AF_UNIX {
		return false, false, err
	}
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_DGRAM {
		return false, false, err
	}
	address, err := unix.Getsockname(fd)
	if err != nil {
		return false, false, err
	}
	endpoint, ok := address.(*unix.SockaddrUnix)
	if !ok {
		return false, false, nil
	}
	from, ok := strings.CutPrefix(endpoint.Name, "/proc/self/fd/")
	parent, valid := strings.CutSuffix(from, "/syswarden.sock")
	number, parseErr := strconv.Atoi(parent)
	if !ok || !valid || parseErr != nil || number < 0 || strconv.Itoa(number) != parent {
		return false, false, nil
	}
	var openedParent unix.Stat_t
	if err := unix.Fstatat(dirFD, parent, &openedParent, 0); err != nil {
		return false, false, err
	}
	if openedParent.Mode&unix.S_IFMT != unix.S_IFDIR || openedParent.Dev != run.Dev || openedParent.Ino != run.Ino {
		return false, false, nil
	}
	// Linux uapi defines SIOCUNIXFILE as SIOCPROTOPRIVATE on AF_UNIX.
	node, err := unix.IoctlRetInt(fd, unix.SIOCPROTOPRIVATE)
	if err != nil {
		return false, false, err
	}
	var actual unix.Stat_t
	err = errors.Join(unix.Fstat(node, &actual), unix.Close(node))
	return false, actual.Dev == want.Dev && actual.Ino == want.Ino, err
}
