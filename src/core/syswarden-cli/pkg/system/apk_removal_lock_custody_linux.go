//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRemovalHeldLockObservation struct {
	Original   apkRemovalDescriptorLockObservation `json:"original"`
	Exited     bool                                `json:"exited"`
	InfoSHA256 string                              `json:"info_sha256"`
}

// Own the duplicate, its original process handle and an independent named-file
// reference together. Callers cannot accidentally use the database-lock Close
// method (which explicitly unlocks an acquired lock) on the native duplicate.
// A single coordinator owns this object. Close only drops references.
//
// This retains the same OFD across native close/exit, not protection against
// explicit unlock or arbitrary privileged writes. Such a change is refused,
// never repaired by silently acquiring a new lock or relaunching native work.
type apkRemovalNativeLockCustody struct {
	root           string
	file           *os.File
	pidfd          *os.File
	named          *apkDatabaseLock
	proof          apkRemovalDescriptorLockObservation
	closed, failed bool
}

func (c *apkRemovalNativeLockCustody) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	var result error
	if c.pidfd != nil {
		result = errors.Join(result, c.pidfd.Close())
	}
	if c.named != nil {
		result = errors.Join(result, c.named.Close())
	}
	if c.file != nil {
		result = errors.Join(result, c.file.Close())
	}
	return result
}

func holdAPKRemovalNativeLock(ctx context.Context, host string, native apkNativeProcess, expected *apkDatabaseLockProposal) (_ *apkRemovalNativeLockCustody, result error) {
	if ctx == nil || ctx.Err() != nil || expected == nil || native.PID <= 1 || native.ParentPID != os.Getpid() {
		return nil, errors.New("APK held lock requires the same live coordinator and original child")
	}
	c := &apkRemovalNativeLockCustody{root: host}
	defer func() {
		if result != nil {
			result = errors.Join(result, c.Close())
		}
	}()
	fd, err := unix.PidfdOpen(native.PID, 0)
	if err != nil {
		return nil, err
	}
	c.pidfd = os.NewFile(uintptr(fd), "apk-native-lock-owner")
	if c.pidfd == nil {
		return nil, errors.Join(errors.New("APK native process handle unavailable"), unix.Close(fd))
	}
	c.file, c.proof, err = retainAPKRemovalNativeLock(ctx, host, native, expected)
	if err != nil {
		return nil, err
	}
	c.named, err = openAPKDatabaseLock(ctx, host, expected, false)
	if err != nil {
		return nil, err
	}
	if _, err = c.Observe(ctx, false); err != nil {
		return nil, err
	}
	return c, nil
}

func apkRemovalLockOwnerExited(pidfd *os.File) (bool, error) {
	if pidfd == nil {
		return false, errors.New("APK native lock lacks its original process handle")
	}
	fd := pidfd.Fd()
	if fd > 1<<31-1 {
		return false, errors.New("APK native lock process descriptor is closed or out of range")
	}
	ready := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(ready, 0)
	if err != nil {
		return false, err
	}
	events := ready[0].Revents
	if n == 0 && events == 0 {
		return false, nil
	}
	if n != 1 || events == 0 || events & ^int16(unix.POLLIN|unix.POLLHUP) != 0 {
		return false, errors.New("APK native lock process handle is invalid or ambiguous")
	}
	return true, nil
}

// terminated=false requires the original process to remain alive. A terminated
// observation requires the retained pidfd to report exit and never reopens a
// numeric PID. It does not reap the process or prove descendant termination.
func (c *apkRemovalNativeLockCustody) Observe(ctx context.Context, terminated bool) (_ apkRemovalHeldLockObservation, result error) {
	var empty apkRemovalHeldLockObservation
	if c == nil || c.closed || c.failed || c.file == nil || c.pidfd == nil || c.named == nil || c.named.held {
		return empty, errors.New("APK native lock custody is absent, closed or permanently refused")
	}
	c.failed = true
	defer func() {
		if result == nil {
			c.failed = false
		}
	}()
	if ctx == nil {
		return empty, errors.New("APK held native lock lacks a context")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	exited, err := apkRemovalLockOwnerExited(c.pidfd)
	if err != nil || exited != terminated {
		return empty, errors.Join(errors.New("APK held native lock owner is in a different lifecycle phase"), err)
	}
	if err = c.named.Revalidate(ctx); err != nil {
		return empty, err
	}
	info, err := c.file.Stat()
	if err != nil {
		return empty, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || apkTransitionStat(st) != c.proof.Lock || c.named.proposal.Lock != c.proof.Lock {
		return empty, errors.New("APK retained native lock no longer has its original inode")
	}
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(c.file.Fd()), &fs); err != nil {
		return empty, err
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC && fs.Type != unix.BTRFS_SUPER_MAGIC && fs.Type != unix.TMPFS_MAGIC {
		return empty, errors.New("APK held native lock requires supported local flock semantics")
	}
	mount, err := openRCWireGuardMutexMount(c.file)
	if err != nil || mount != c.proof.MountID {
		return empty, errors.Join(errors.New("APK held native lock mount changed"), err)
	}
	proc, err := os.OpenRoot("/proc/self")
	if err != nil {
		return empty, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	anchor, err := proc.Open(".")
	if err != nil {
		return empty, err
	}
	fsErr := unix.Fstatfs(int(anchor.Fd()), &fs)
	closeErr := anchor.Close()
	if fsErr != nil || closeErr != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return empty, errors.Join(errors.New("APK retained lock requires kernel procfs"), fsErr, closeErr)
	}
	read := func() ([]byte, error) {
		return readBoundedFirewallRemovalProcFile(proc, "fdinfo/"+strconv.FormatUint(uint64(c.file.Fd()), 10), 4096)
	}
	raw, err := read()
	if err != nil {
		return empty, err
	}
	device, err := parseAPKRemovalRetainedFlock(raw, c.proof.Native.PID, exited, c.proof.Lock.Inode, mount)
	if err != nil || device != c.proof.KernelDevice {
		return empty, errors.Join(errors.New("APK original held description lost its exclusive flock"), err)
	}
	if err = unix.Flock(int(c.named.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		return empty, errors.Join(errors.New("APK native exclusion was lost; refusal cannot reacquire authority"), unix.Flock(int(c.named.file.Fd()), unix.LOCK_UN))
	} else if !errors.Is(err, unix.EWOULDBLOCK) {
		return empty, err
	}
	final, err := read()
	if err != nil || string(final) != string(raw) {
		return empty, errors.Join(errors.New("APK retained lock record changed during observation"), err)
	}
	if err = c.named.Revalidate(ctx); err != nil {
		return empty, err
	}
	exited, err = apkRemovalLockOwnerExited(c.pidfd)
	if err != nil || exited != terminated {
		return empty, errors.Join(errors.New("APK held native lock owner changed lifecycle phase"), err)
	}
	return apkRemovalHeldLockObservation{c.proof, exited, apkTransitionDigest(raw)}, ctx.Err()
}
