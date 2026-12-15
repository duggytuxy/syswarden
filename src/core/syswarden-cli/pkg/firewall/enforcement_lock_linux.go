//go:build linux

package firewall

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Keep the original directory open as well as the shared lock. The same lock
// inode can be moved into a replacement directory while a reader holds it.
type enforcementLock struct {
	parent     *os.File
	parentInfo os.FileInfo
	file       *os.File
}

// The writer creates and chmods its lock. An observer can only use an
// existing private single-link file and must never wait for the writer.
func openEnforcementLock(path string) (*enforcementLock, error) {
	parent, err := openNFTPolicyParent(path)
	if err != nil {
		return nil, errEnforcementUnavailable
	}
	l := &enforcementLock{parent: parent}
	l.parentInfo, err = parent.Stat()
	if err != nil {
		l.close()
		return nil, errEnforcementUnavailable
	}
	prior, err := os.Lstat(path)
	if err != nil || !safeEnforcementLock(prior) {
		l.close()
		return nil, errEnforcementUnavailable
	}
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		l.close()
		return nil, errEnforcementUnavailable
	}
	l.file = os.NewFile(uintptr(fd), path)
	current, err := l.file.Stat()
	if err != nil || !sameNFTFileIdentity(prior, current) ||
		unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB) != nil || !l.valid() {
		l.close()
		return nil, errEnforcementUnavailable
	}
	return l, nil
}

func safeEnforcementLock(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == 0600 && stat.Nlink == 1 && int64(stat.Uid) == int64(os.Geteuid())
}

func (l *enforcementLock) valid() bool {
	held, err := l.file.Stat()
	if err != nil || !safeEnforcementLock(held) {
		return false
	}
	named, err := os.Lstat(l.file.Name())
	if err != nil || !sameNFTFileIdentity(held, named) {
		return false
	}

	// Reopen without following symlinks and recheck ownership and permissions.
	// Unrelated entries in /run can change its size, link count and timestamps.
	parent, err := openNFTPolicyParent(l.file.Name())
	if err != nil {
		return false
	}
	defer func() { _ = parent.Close() }()
	current, err := parent.Stat()
	if err != nil || !os.SameFile(l.parentInfo, current) || l.parentInfo.Mode() != current.Mode() || current.Mode().Perm()&0022 != 0 {
		return false
	}
	before, ok := l.parentInfo.Sys().(*syscall.Stat_t)
	after, valid := current.Sys().(*syscall.Stat_t)
	return ok && valid && before.Uid == after.Uid && before.Gid == after.Gid && int64(after.Uid) == int64(os.Geteuid())
}

func (l *enforcementLock) close() {
	if l.file != nil {
		_ = l.file.Close()
	}
	_ = l.parent.Close()
}
