//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

// A file handle and birth time distinguish a recreated inode even after reboot.
// Mode, owner and group are part of the approved public identity.
type debFinishGeneration struct {
	Device     uint64                       `json:"device"`
	Inode      uint64                       `json:"inode"`
	Mode       uint32                       `json:"mode"`
	UID        uint32                       `json:"uid"`
	GID        uint32                       `json:"gid"`
	Generation config.APKHookFileGeneration `json:"generation"`
}

func debFinishFileGeneration(file *os.File) (debFinishGeneration, error) {
	var empty debFinishGeneration
	info, err := file.Stat()
	if err != nil {
		return empty, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return empty, errors.New("Debian removal object lacks native metadata")
	}
	gen, err := config.ObserveAPKHookFileGeneration(file)
	if err != nil {
		return empty, err
	}
	return debFinishGeneration{st.Dev, st.Ino, st.Mode, st.Uid, st.Gid, gen}, nil
}

type debFinishDatabaseOrigin struct {
	Parent debFinishGeneration `json:"parent"`
	Lock   debFinishGeneration `json:"lock"`
}

type debFinishBackend struct {
	parent *pinnedServiceDirectory
	path   string
	file   *os.File
	origin debFinishDatabaseOrigin
}

// Open only the existing dpkg lock. A new file, even at the designated name,
// would permit two transactions to believe they have exclusive access.
func openDEBFinishBackend(path string, uid, gid uint32) (_ *debFinishBackend, result error) {
	dir, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			dir.close()
		}
	}()
	parent, err := debFinishFileGeneration(dir.file)
	if err != nil {
		return nil, err
	}
	if parent.UID != uid || parent.GID != gid || parent.Mode&(unix.S_IFMT|0022) != unix.S_IFDIR {
		return nil, errors.New("Debian backend directory ownership differs")
	}
	fd, err := unix.Openat(dir.fd, "lock", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), filepath.Join(path, "lock"))
	defer func() {
		if result != nil {
			result = errors.Join(result, file.Close())
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Nlink != 1 || st.Uid != uid || st.Gid != gid || st.Mode&07777 != 0640 && st.Mode&07777 != 0600 || st.Size != 0 {
		return nil, errors.New("Debian backend lock metadata is ambiguous")
	}
	object, err := debFinishFileGeneration(file)
	if err != nil {
		return nil, err
	}
	lease := &debFinishBackend{dir, path, file, debFinishDatabaseOrigin{parent, object}}
	if err = lease.named(); err != nil {
		return nil, err
	}
	return lease, nil
}

func (b *debFinishBackend) close() error {
	b.parent.close()
	return b.file.Close()
}

func (b *debFinishBackend) named() error {
	if err := attestRetainedDirectoryParent(b.path, b.parent, false); err != nil {
		return err
	}
	named, err := b.parent.root.Lstat("lock")
	if err != nil {
		return err
	}
	held, err := b.file.Stat()
	if err != nil {
		return err
	}
	parent, err := debFinishFileGeneration(b.parent.file)
	if err != nil {
		return err
	}
	obj, err := debFinishFileGeneration(b.file)
	if err != nil {
		return err
	}
	st, ok := held.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Size != 0 || !os.SameFile(named, held) || parent != b.origin.Parent || obj != b.origin.Lock {
		return errors.New("Debian backend lock or directory generation changed")
	}
	return nil
}

func (b *debFinishBackend) attestManagerLock(pid int) error {
	if pid <= 1 {
		return errors.New("Debian backend manager identity is unavailable")
	}
	fl := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	if err := unix.FcntlFlock(b.file.Fd(), unix.F_GETLK, &fl); err != nil {
		return err
	}
	if fl.Type != unix.F_WRLCK || int(fl.Pid) != pid || fl.Start != 0 || fl.Len != 0 {
		return errors.New("the original dpkg manager does not hold its complete backend write lock")
	}
	return b.named()
}

// A Linux open-file-description write lock conflicts with dpkg's whole-file
// POSIX write lock. Closing another descriptor cannot release our lease.
// Its acquisition proves present exclusion only.
func (b *debFinishBackend) withLease(ctx context.Context, original debFinishDatabaseOrigin, inspect func() error) (result error) {
	if ctx == nil || inspect == nil || b.origin != original {
		return errors.New("Debian backend lease lacks the enrolled original")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.named(); err != nil {
		return err
	}
	fl := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart}
	if err := unix.FcntlFlock(b.file.Fd(), unix.F_OFD_SETLK, &fl); err != nil {
		return err
	}
	defer func() {
		fl.Type = unix.F_UNLCK
		result = errors.Join(result, unix.FcntlFlock(b.file.Fd(), unix.F_OFD_SETLK, &fl))
	}()
	if err := b.named(); err != nil {
		return err
	}
	if err := inspect(); err != nil {
		return err
	}
	return errors.Join(ctx.Err(), b.named())
}
