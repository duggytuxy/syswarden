package integrity

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Location is private policy for one enrolled directory under an independently
// trusted parent descriptor. RootID ties the entry to the approved scope.
type Location struct {
	Parent Root   `json:"-"`
	Name   string `json:"-"`
	RootID string `json:"-"`
}

// The monitor serializes checks and keeps the original child pinned so that
// a replacement cannot reuse its inode while this binding is active.
type rootBinding struct {
	parent   int
	active   bool
	location Location
	root     Root
	rootID   string
}

// openLocation borrows parent. The caller owns both the binding and the child.
func openLocation(parent *os.File, location Location, scope Scope) (*rootBinding, *os.File, error) {
	if _, err := scopeDigest(scope); err != nil || !validRoot(location.Parent) ||
		!validatePaths([]string{location.Name}) || strings.Contains(location.Name, "/") {
		return nil, nil, ErrCaptureScope
	}
	dir, _, err := duplicateRoot(parent)
	if err != nil {
		return nil, nil, ErrCaptureScope
	}
	b := &rootBinding{parent: dir, active: true, location: location, root: scope.Root, rootID: scope.RootID}
	fd, err := b.resolve()
	if err != nil {
		_ = b.close()
		return nil, nil, ErrCaptureScope
	}
	return b, os.NewFile(uintptr(fd), "integrity.root"), nil
}

// Check the parent's identity before resolving the name. Compare transient
// metadata only within this lookup so earlier sibling changes are harmless.
func (b *rootBinding) resolve() (int, error) {
	var base unix.Stat_t
	if b == nil || !b.active || b.location.RootID != b.rootID ||
		unix.Fstat(b.parent, &base) != nil || base.Mode&unix.S_IFMT != unix.S_IFDIR ||
		base.Nlink == 0 || captureIdentity(base) != b.location.Parent {
		return -1, ErrCaptureChanged
	}
	fd, err := openCapturePath(b.parent, b.location.Name)
	if err != nil {
		return -1, ErrCaptureChanged
	}
	p := capturePin{name: b.location.Name, fd: fd}
	if unix.Fstat(fd, &p.st) != nil || p.st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		p.st.Nlink == 0 || p.st.Dev != base.Dev || captureIdentity(p.st) != b.root ||
		!p.bound(b.parent) || !sameCapture(b.parent, base) {
		_ = unix.Close(fd)
		return -1, ErrCaptureChanged
	}
	return fd, nil
}

func (b *rootBinding) check() error {
	fd, err := b.resolve()
	if err != nil || unix.Close(fd) != nil {
		return ErrCaptureChanged
	}
	return nil
}

func (b *rootBinding) close() error {
	if b == nil || !b.active {
		return nil
	}
	b.active = false
	if unix.Close(b.parent) != nil {
		return ErrCaptureChanged
	}
	return nil
}
