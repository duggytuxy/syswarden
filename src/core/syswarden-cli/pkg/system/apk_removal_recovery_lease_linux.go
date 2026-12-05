//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// Revalidate observes the original fresh recovery OFD. It never reacquires a
// missing lock: a remembered boolean or unchanged lock inode is insufficient
// after an accidental unlock, downgrade or descriptor substitution.
func (l *apkRemovalKeeperRecoveryLease) Revalidate(ctx context.Context) (result error) {
	if ctx == nil || l == nil || l.lock == nil || !l.lock.held || l.lock.file == nil {
		return errors.New("APK recovery lease is absent or closed")
	}
	if err := l.lock.Revalidate(ctx); err != nil {
		return err
	}
	file := l.lock.file
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return err
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC && fs.Type != unix.BTRFS_SUPER_MAGIC && fs.Type != unix.TMPFS_MAGIC {
		return errors.New("APK recovery lease requires supported local flock semantics")
	}
	mount, err := openRCWireGuardMutexMount(file)
	if err != nil {
		return err
	}
	proc, err := os.OpenRoot("/proc/self")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	anchor, err := proc.Open(".")
	if err != nil {
		return err
	}
	readErr := unix.Fstatfs(int(anchor.Fd()), &fs)
	if err = errors.Join(readErr, anchor.Close()); err != nil {
		return err
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		return errors.New("APK recovery lease requires kernel descriptor evidence")
	}
	name := "fdinfo/" + strconv.FormatUint(uint64(file.Fd()), 10)
	raw, err := readBoundedFirewallRemovalProcFile(proc, name, 4096)
	if err != nil {
		return err
	}
	if _, err = parseAPKRemovalDescriptorFlock(raw, os.Getpid(), l.lock.proposal.Lock.Inode, mount); err != nil {
		return errors.Join(errors.New("APK recovery description lost its exclusive flock"), err)
	}
	if err = l.lock.Revalidate(ctx); err != nil {
		return err
	}
	after, err := readBoundedFirewallRemovalProcFile(proc, name, 4096)
	if err != nil || string(after) != string(raw) {
		return errors.Join(errors.New("APK recovery descriptor changed during observation"), err)
	}
	return ctx.Err()
}
