package integrity

import (
	"context"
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

// LocationChain lists one to sixteen enrolled names starting at the trusted
// directory. Each Parent identifies the directory containing Name. The next
// Parent identifies that entry. The final entry must be the approved root.
// Resolve the entire chain independently under the same root ID.
type LocationChain []Location

// Hold every intermediate directory to prevent inode reuse while active.
// The caller holds the leaf separately for capture. Serialize all checks.
type rootBinding struct {
	parent    int
	active    bool
	lost      bool
	base      Root
	ancestors []capturePin
	attrs     []string
	selection capturePolicy
	name      string
	root      Root
}

func locationNames(chain LocationChain, scope Scope) ([]string, error) {
	if _, err := scopeDigest(scope); err != nil || len(chain) == 0 || len(chain) > maxDepth {
		return nil, ErrCaptureScope
	}
	names := make([]string, len(chain))
	for i, entry := range chain {
		if entry.RootID != scope.RootID || !validRoot(entry.Parent) || entry.Parent.Device != scope.Root.Device ||
			!validatePaths([]string{entry.Name}) || strings.Contains(entry.Name, "/") {
			return nil, ErrCaptureScope
		}
		names[i] = entry.Name
	}
	name := strings.Join(names, "/")
	if len(name) > maxPathBytes {
		return nil, ErrCaptureScope
	}
	return names, nil
}

// Resolve each prefix from the trusted descriptor, never from a parent
// that may already have moved. Do not follow an unverified directory.
func openLocation(parent *os.File, chain LocationChain, scope Scope) (*rootBinding, *os.File, error) {
	names, err := locationNames(chain, scope)
	if err != nil {
		return nil, nil, err
	}
	name := strings.Join(names, "/")
	dir, base, err := duplicateRoot(parent)
	if err != nil {
		return nil, nil, ErrCaptureScope
	}
	b := &rootBinding{parent: dir, active: true, base: chain[0].Parent, name: name, root: scope.Root}
	if captureIdentity(base) != b.base {
		_ = b.close()
		return nil, nil, ErrCaptureScope
	}
	for i := 1; i < len(chain); i++ {
		p, err := b.pin(strings.Join(names[:i], "/"), chain[i].Parent)
		if err != nil {
			_ = b.close()
			return nil, nil, ErrCaptureScope
		}
		b.ancestors = append(b.ancestors, p)
	}
	fd, err := b.resolve()
	if err != nil {
		_ = b.close()
		return nil, nil, ErrCaptureScope
	}
	return b, os.NewFile(uintptr(fd), "integrity.root"), nil
}

func (b *rootBinding) pin(name string, want Root) (capturePin, error) {
	fd, err := openCapturePath(b.parent, name)
	if err != nil {
		return capturePin{}, ErrCaptureChanged
	}
	p := capturePin{name: name, fd: fd}
	if unix.Fstat(fd, &p.st) != nil || p.st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		p.st.Nlink == 0 || captureIdentity(p.st) != want || !p.bound(b.parent) {
		_ = unix.Close(fd)
		return capturePin{}, ErrCaptureChanged
	}
	return p, nil
}

// Refresh transient metadata on each check so earlier sibling changes
// are harmless. Recheck all names and held descriptors after resolving
// the leaf. Its identity alone cannot rule out a substituted ancestor.
func (b *rootBinding) resolve() (int, error) {
	var base unix.Stat_t
	if b == nil || !b.active || b.lost || unix.Fstat(b.parent, &base) != nil || base.Mode&unix.S_IFMT != unix.S_IFDIR ||
		base.Nlink == 0 || captureIdentity(base) != b.base {
		return -1, ErrCaptureChanged
	}
	for i := range b.ancestors {
		p := &b.ancestors[i]
		var current unix.Stat_t
		if unix.Fstat(p.fd, &current) != nil || current.Nlink == 0 || captureIdentity(current) != captureIdentity(p.st) {
			return -1, ErrCaptureChanged
		}
		p.st = current
		if !p.bound(b.parent) {
			return -1, ErrCaptureChanged
		}
	}
	leaf, err := b.pin(b.name, b.root)
	if err != nil {
		return -1, ErrCaptureChanged
	}
	if b.attrs != nil && (!b.attributesMatch(base, leaf) || !leaf.bound(b.parent)) {
		_ = unix.Close(leaf.fd)
		return -1, ErrCaptureChanged
	}
	for i := len(b.ancestors) - 1; i >= 0; i-- {
		if !b.ancestors[i].bound(b.parent) {
			_ = unix.Close(leaf.fd)
			return -1, ErrCaptureChanged
		}
	}
	if !sameCapture(b.parent, base) {
		_ = unix.Close(leaf.fd)
		return -1, ErrCaptureChanged
	}
	return leaf.fd, nil
}

func (b *rootBinding) check() error {
	fd, err := b.resolve()
	if err != nil || unix.Close(fd) != nil {
		return ErrCaptureChanged
	}
	return nil
}

// Even a full selection pinned under the original descriptor can now be
// outside the enrolled path. Check the entire policy before each readable
// open. A later restoration must not mask a loss from the final check.
func (b *rootBinding) readCapture(ctx context.Context, proc int, p capturePin, budget *int) (File, error) {
	if b != nil && b.check() != nil {
		b.lost = true
		return File{}, ErrCaptureChanged
	}
	return readCapture(ctx, proc, p, budget)
}

func (b *rootBinding) close() error {
	if b == nil || !b.active {
		return nil
	}
	b.active = false
	var err error
	for _, p := range b.ancestors {
		if unix.Close(p.fd) != nil {
			err = ErrCaptureChanged
		}
	}
	if unix.Close(b.parent) != nil {
		return ErrCaptureChanged
	}
	return err
}
