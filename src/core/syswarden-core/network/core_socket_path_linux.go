//go:build linux

package network

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// The producer binds through a retained owner-controlled directory. Keep an
// O_PATH reference to the filesystem socket inode as long as cleanup is
// possible: the listening descriptor itself refers to a different sockfs inode.
type coreSocketPath struct {
	parent *os.File
	node   *os.File
	name   string
	uid    int
}

func openCoreSocketPath(path string, uid int) (*coreSocketPath, error) {
	if uid < 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid core socket path")
	}
	parentName := filepath.Dir(path)
	parent, err := os.OpenFile(parentName, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0) // #nosec G304 -- Open only the selected socket parent directory. Before binding, verify its named inode, permissions and owner.
	if err != nil {
		return nil, err
	}
	s := &coreSocketPath{parent: parent, name: filepath.Base(path), uid: uid}
	if err := s.verifyParent(); err != nil {
		return nil, errors.Join(err, parent.Close())
	}
	return s, nil
}

func (s *coreSocketPath) verifyParent() error {
	info, err := s.parent.Stat()
	if err != nil {
		return err
	}
	owner, err := haFenceOwnerUID(info)
	current, namedErr := os.Lstat(s.parent.Name())
	if err != nil || namedErr != nil || !os.SameFile(info, current) || !info.IsDir() || info.Mode().Perm()&0022 != 0 || owner != s.uid {
		return errors.Join(errors.New("core socket parent is not the original owner-controlled directory"), err, namedErr)
	}
	return nil
}

func coreSocketFDPath(file *os.File) string {
	return "/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10)
}

func (s *coreSocketPath) bindPath() string {
	return filepath.Join(coreSocketFDPath(s.parent), s.name)
}

// Called only after this listener's exclusive bind succeeded. A failed bind
// leaves node nil, including when any live or abandoned object owns the name.
func (s *coreSocketPath) pinBoundNode() error {
	fd, err := unix.Openat(int(s.parent.Fd()), s.name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	node := os.NewFile(uintptr(fd), s.name)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || int(st.Uid) != s.uid || st.Nlink != 1 {
		return errors.Join(errors.New("core socket did not create a single-link owner-controlled endpoint"), err, node.Close())
	}
	s.node = node
	return s.verify()
}

func (s *coreSocketPath) verify() error {
	if err := s.verifyParent(); err != nil {
		return err
	}
	current, err := os.Lstat(s.bindPath())
	if err != nil {
		return err
	}
	original, err := s.node.Stat()
	if err != nil || !os.SameFile(original, current) {
		return errors.Join(fmt.Errorf("core socket %s changed after binding", s.name), err)
	}
	return nil
}

func (s *coreSocketPath) close() (result error) {
	if s.node != nil {
		if err := s.verify(); err == nil {
			result = unix.Unlinkat(int(s.parent.Fd()), s.name, 0)
		} else if !errors.Is(err, os.ErrNotExist) {
			result = err
		}
		result = errors.Join(result, s.node.Close())
	}
	return errors.Join(result, s.parent.Close())
}
