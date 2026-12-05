//go:build linux

package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Runtime custody reserves byte zero of the existing approval lock. Linux OFD
// record locks and flock publication locks are distinct on the local
// filesystems admitted below. No file or approval is created by this protocol.
// The core retains READ until process exit; fresh retirement requires WRITE.
// This is not authority over historical consumers, descendants or host effects
// that precede activation retirement. These bytes are shared with the core.
type activationRuntimeCustody struct {
	path             string
	uid              uint32
	parent           *os.Root
	root             *os.Root
	file             *os.File
	parentIdentity   activationDirectoryIdentity
	directory        activationDirectoryIdentity
	lock             activationFileIdentity
	mode             int16
	held             bool
	closed           bool
	lockRemoved      bool
	directoryRemoved bool
}

func openActivationRuntimeCustody(path string, uid uint32, directory activationDirectoryIdentity, lock activationFileIdentity) (_ *activationRuntimeCustody, result error) {
	owner := &activationRuntimeCustody{path: path, uid: uid, directory: directory, lock: lock}
	defer func() {
		if result != nil {
			result = errors.Join(result, owner.Close())
		}
	}()
	if directory.Mode != 0700 || lock.Mode != 0600 || lock.Size != 0 || lock.Links != 1 || lock.SHA256 != activationDigest(nil) {
		return nil, errors.New("runtime custody requires an existing private approval namespace")
	}
	var err error
	owner.parent, owner.parentIdentity, err = openActivationDirectory(filepath.Dir(path), uid)
	if err != nil {
		return nil, err
	}
	var actual activationDirectoryIdentity
	owner.root, actual, err = openActivationDirectory(path, uid)
	if err != nil || actual != directory {
		return nil, errors.Join(errors.New("runtime approval directory changed"), err)
	}
	owner.file, err = owner.root.OpenFile(activationLockName, os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(owner.file.Fd()), &fs); err != nil {
		return nil, err
	}
	switch fs.Type {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
	default:
		return nil, errors.New("runtime approval custody requires an admitted local filesystem")
	}
	if err := owner.checkNamespace(); err != nil {
		return nil, err
	}
	return owner, nil
}

func (owner *activationRuntimeCustody) acquire(exclusive bool) error {
	if owner == nil || owner.held {
		return errors.New("runtime custody cannot be reacquired or converted")
	}
	if err := owner.checkNamespace(); err != nil {
		return err
	}
	mode := int16(unix.F_RDLCK)
	if exclusive {
		mode = unix.F_WRLCK
	}
	lock := unix.Flock_t{Type: mode, Whence: int16(io.SeekStart), Start: 0, Len: 1}
	if err := unix.FcntlFlock(owner.file.Fd(), unix.F_OFD_SETLK, &lock); err != nil {
		return fmt.Errorf("runtime approval custody conflicts with a live consumer or retirement owner: %w", err)
	}
	owner.mode, owner.held = mode, true
	return owner.Revalidate()
}

func (owner *activationRuntimeCustody) checkNamespace() error {
	if owner == nil || owner.closed || owner.file == nil || owner.root == nil || owner.parent == nil {
		return errors.New("runtime approval custody is unavailable")
	}
	parent, actualParent, err := openActivationDirectory(filepath.Dir(owner.path), owner.uid)
	if err != nil {
		return err
	}
	_ = parent.Close()
	heldParent, err := owner.parent.Stat(".")
	if err != nil {
		return err
	}
	parentIdentity, err := activationDirectoryFrom(heldParent, owner.uid)
	if err != nil || actualParent != owner.parentIdentity || parentIdentity != owner.parentIdentity {
		return errors.New("runtime approval parent was replaced")
	}
	if owner.directoryRemoved {
		if _, err := owner.parent.Lstat(filepath.Base(owner.path)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("retired runtime approval directory reappeared")
		}
	} else {
		root, current, err := openActivationDirectory(owner.path, owner.uid)
		if err != nil {
			return err
		}
		_ = root.Close()
		held, err := owner.root.Stat(".")
		if err != nil {
			return err
		}
		heldIdentity, err := activationDirectoryFrom(held, owner.uid)
		if err != nil || current != owner.directory || heldIdentity != owner.directory {
			return errors.New("runtime approval directory was replaced")
		}
	}
	info, err := owner.file.Stat()
	if err != nil {
		return err
	}
	if owner.lockRemoved {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || uint64(st.Dev) != owner.lock.Device || st.Ino != owner.lock.Inode || st.Uid != owner.lock.UID || st.Gid != owner.lock.GID || info.Mode().Perm() != 0600 || st.Nlink != 0 || info.Size() != 0 {
			return errors.New("retired original runtime lock changed")
		}
		if _, err := owner.root.Lstat(activationLockName); !errors.Is(err, os.ErrNotExist) {
			return errors.New("retired runtime lock name reappeared")
		}
	} else {
		held, err := activationFileFrom(info, nil, owner.uid, 0)
		if err != nil || held != owner.lock {
			return errors.New("held runtime approval lock changed")
		}
		raw, named, err := readActivationFile(owner.root, activationLockName, owner.uid, 0)
		if err != nil || len(raw) != 0 || named != owner.lock {
			return errors.New("runtime approval lock was replaced")
		}
	}
	return nil
}

func (owner *activationRuntimeCustody) Revalidate() error {
	if owner == nil || !owner.held {
		return errors.New("runtime approval custody was not acquired")
	}
	if err := owner.checkNamespace(); err != nil {
		return err
	}
	if err := owner.checkKernelLock(); err != nil {
		return err
	}
	return owner.checkNamespace()
}

// Verify this open description's actual kernel lock. A remembered acquisition
// or another process's conflicting lock cannot substitute for this fdinfo row.
func (owner *activationRuntimeCustody) checkKernelLock() (result error) {
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	anchor, err := proc.Open(".")
	if err != nil {
		return err
	}
	var fs unix.Statfs_t
	fsErr := unix.Fstatfs(int(anchor.Fd()), &fs)
	closeErr := anchor.Close()
	if fsErr != nil || closeErr != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return errors.Join(errors.New("runtime custody requires kernel procfs"), fsErr, closeErr)
	}
	info, err := proc.OpenFile(strconv.Itoa(os.Getpid())+"/fdinfo/"+strconv.FormatUint(uint64(owner.file.Fd()), 10), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, info.Close()) }()
	raw, err := io.ReadAll(io.LimitReader(info, 16385))
	if err != nil || len(raw) > 16384 {
		return errors.Join(errors.New("runtime custody fdinfo exceeds its bound"), err)
	}
	mode := "READ"
	if owner.mode == unix.F_WRLCK {
		mode = "WRITE"
	} else if owner.mode != unix.F_RDLCK {
		return errors.New("runtime custody lock mode is invalid")
	}
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "lock:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[2] != "OFDLCK" {
			continue
		}
		if len(fields) != 9 || fields[3] != "ADVISORY" || fields[4] != mode || fields[5] != "-1" || fields[7] != "0" || fields[8] != "0" {
			return errors.New("runtime custody has an unexpected OFD lock")
		}
		device := strings.Split(fields[6], ":")
		if len(device) != 3 || device[2] != strconv.FormatUint(owner.lock.Inode, 10) {
			return errors.New("runtime custody OFD inode differs")
		}
		// Overlay lock device numbers can differ from stat.Dev. This row is
		// descriptor-local; named and held inode metadata are checked separately.
		if _, err := strconv.ParseUint(device[0], 16, 32); err != nil {
			return errors.New("runtime custody OFD device is invalid")
		}
		if _, err := strconv.ParseUint(device[1], 16, 32); err != nil {
			return errors.New("runtime custody OFD device is invalid")
		}
		count++
	}
	if count != 1 {
		return errors.New("original runtime OFD lock is no longer held")
	}
	return nil
}

func (owner *activationRuntimeCustody) Close() error {
	if owner == nil || owner.closed {
		return nil
	}
	owner.closed = true
	var err error
	if owner.file != nil {
		err = errors.Join(err, owner.file.Close())
	}
	if owner.root != nil {
		err = errors.Join(err, owner.root.Close())
	}
	if owner.parent != nil {
		err = errors.Join(err, owner.parent.Close())
	}
	return err
}
