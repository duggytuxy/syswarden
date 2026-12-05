//go:build linux

package firewall

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

var errNFTCustodyAbsent = errors.New("original firewall custody directory is absent")

type nftCustodyRename func(int, string, int, string, uint) error

func openNFTPolicyParent(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("firewall custody path is not absolute and canonical")
	}
	return openNFTCustodyDirectory(unix.AT_FDCWD, filepath.Dir(path), false)
}

func openNFTCustodyDirectory(at int, name string, private bool) (*os.File, error) {
	fd, err := unix.Openat2(at, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(fd), name)
	info, err := directory.Stat()
	if err == nil {
		st := info.Sys().(*syscall.Stat_t)
		if int64(st.Uid) == int64(os.Geteuid()) && st.Nlink != 0 && info.Mode().Perm()&0022 == 0 &&
			(!private || info.Mode().Perm() == 0700) {
			return directory, nil
		}
	}
	return nil, errors.Join(fmt.Errorf("firewall custody directory %s has unsafe ownership or permissions", name), err, directory.Close())
}

// Both names are resolved from the original directory descriptors. Rechecking
// the visible parent also rejects a newly linked ancestor of the public policy.
func attestNFTCustodyDirectory(at int, directory *os.File, private bool) error {
	current, err := openNFTCustodyDirectory(at, directory.Name(), private)
	if err != nil {
		return err
	}
	defer current.Close()
	held, heldErr := directory.Stat()
	named, nameErr := current.Stat()
	if heldErr != nil || nameErr != nil || !sameNFTFileIdentity(held, named) {
		return errors.Join(fmt.Errorf("firewall custody directory %s changed", directory.Name()), heldErr, nameErr)
	}
	return nil
}

func attestNFTPolicyCustody(parent, custody *os.File) error {
	if err := attestNFTCustodyDirectory(unix.AT_FDCWD, parent, false); err != nil {
		return err
	}
	return attestNFTCustodyDirectory(int(parent.Fd()), custody, true)
}

func openNFTPolicyCustody(parent *os.File, name string, create bool) (*os.File, error) {
	if name == "" || name == "." || name == ".." || name == "/" || filepath.Base(name) != name {
		return nil, fmt.Errorf("invalid private firewall staging directory name")
	}
	if err := attestNFTCustodyDirectory(unix.AT_FDCWD, parent, false); err != nil {
		return nil, err
	}
	at := int(parent.Fd())
	if create {
		if err := unix.Mkdirat(at, name, 0700); err != nil {
			return nil, err
		}
	}
	custody, err := openNFTCustodyDirectory(at, name, true)
	if !create && errors.Is(err, fs.ErrNotExist) {
		if err := attestNFTCustodyDirectory(unix.AT_FDCWD, parent, false); err != nil {
			return nil, err
		}
		return nil, errNFTCustodyAbsent
	}
	if err != nil {
		return nil, err
	}
	if err := attestNFTPolicyCustody(parent, custody); err != nil {
		return nil, errors.Join(err, custody.Close())
	}
	return custody, nil
}

func removeEmptyNFTCustody(parent, custody *os.File) error {
	if err := attestNFTPolicyCustody(parent, custody); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(parent.Fd()), custody.Name(), unix.AT_REMOVEDIR); err != nil {
		return err
	}
	return parent.Sync()
}

// Read and recheck the same named entry relative to the original parent.
func nftPolicyFileObjectAt(parent *os.File, name string) (string, error) {
	at := int(parent.Fd())
	fd, err := unix.Openat(at, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return identifyNFTPolicyFile(os.NewFile(uintptr(fd), name), "", func() (os.FileInfo, error) {
		current, err := unix.Openat(at, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(current), name)
		defer file.Close()
		return file.Stat()
	})
}
