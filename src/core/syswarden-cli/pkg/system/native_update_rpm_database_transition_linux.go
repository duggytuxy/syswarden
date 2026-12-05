//go:build linux

package system

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const nativeRPMDatabaseDirectory = "/usr/lib/sysimage/rpm"
const nativeRPMDatabaseMain = nativeRPMDatabaseDirectory + "/rpmdb.sqlite"

// This process-owned phase is deliberately absent from serialized proofs. The
// original complete observation stays immutable after RPMDB becomes a write set.
// DNF history and authenticated bundles retain their original OFD locks/custody.
type nativeRPMDatabaseWriteSet struct {
	watchDescriptor int
	main            nativeRPMQueryIdentity
	lock            nativeRPMQueryIdentity
}

func (w *nativeRPMDatabaseWriteSet) covers(name string) bool {
	return w != nil && (name == nativeRPMDatabaseMain || name == nativeRPMDatabaseMain+"-wal" || name == nativeRPMDatabaseMain+"-shm")
}
func (w *nativeRPMDatabaseWriteSet) events(raw []byte) error {
	for len(raw) > 0 {
		if len(raw) < 16 {
			return errors.New("RPM database mutation event is truncated")
		}
		wd := binary.NativeEndian.Uint32(raw[:4])
		mask := binary.NativeEndian.Uint32(raw[4:8])
		length := int(binary.NativeEndian.Uint32(raw[12:16]))
		if length < 0 || length > len(raw)-16 {
			return errors.New("RPM database mutation event exceeds its bound")
		}
		name := strings.TrimRight(string(raw[16:16+length]), "\x00")
		cookie := binary.NativeEndian.Uint32(raw[8:12])
		raw = raw[16+length:]
		// A writable native lock descriptor can close without writing anything.
		// Permit only this exact no-mutation event on the retained directory.
		// Held and named lock identities remain immutable and are revalidated
		// separately. This event neither identifies its actor nor proves that
		// a process-associated native lock remained held across the close.
		if w.watchDescriptor > 0 && wd <= 0x7fffffff && int64(wd) == int64(w.watchDescriptor) && name == ".rpm.lock" && mask == unix.IN_CLOSE_WRITE && cookie == 0 {
			continue
		}
		if wd > 0x7fffffff || int64(wd) != int64(w.watchDescriptor) || !w.covers(nativeRPMDatabaseDirectory+"/"+name) || mask == 0 || mask&^(uint32(unix.IN_CREATE|unix.IN_MODIFY|unix.IN_CLOSE_WRITE|unix.IN_ATTRIB|unix.IN_DELETE)) != 0 || name == "rpmdb.sqlite" && mask&(unix.IN_CREATE|unix.IN_DELETE) != 0 {
			return errors.New("native RPM changed input outside its exact SQLite write set")
		}
	}
	return nil
}
func (w *nativeRPMDatabaseWriteSet) revalidate(s *nativeRPMQuerySource) error {
	if w == nil || s == nil || s.root != "/" || s.uid != 0 || s.gid != 0 {
		return errors.New("RPM database write set lacks production custody")
	}
	directory := s.dirs[nativeRPMDatabaseDirectory]
	if directory == nil {
		return errors.New("RPM database directory lost custody")
	}
	if err := attestRetainedDirectoryParent(nativeRPMDatabaseDirectory, directory, false); err != nil {
		return err
	}
	marker, markerPresent := s.images[nativeRPMDatabaseMarker]
	if markerPresent == s.absent[nativeRPMDatabaseMarker] || markerPresent && (marker.Path != nativeRPMDatabaseMarker || s.files[nativeRPMDatabaseMarker] == nil || marker.Identity.Size != 0 || marker.Identity.Mode != 0644 || marker.SHA256 != apkTransitionDigest(nil)) {
		return errors.New("RPM database marker lacks its original immutable presence or absence")
	}
	f, err := directory.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := f.Readdirnames(6)
	closeErr := f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) < 2 || len(names) > 5 {
		return errors.New("RPM database write set has unclassified membership")
	}
	haveMain, haveLock, haveMarker := false, false, false
	for _, name := range names {
		logical := filepath.Join(nativeRPMDatabaseDirectory, name)
		if logical != nativeRPMTransactionLockPath && logical != nativeRPMDatabaseMarker && !w.covers(logical) {
			return errors.New("RPM database gained an unapproved member")
		}
		named, err := directory.root.Lstat(name)
		if err != nil {
			return err
		}
		identity, err := nativeRPMQueryInfo(named, 0, 0, false)
		if err != nil {
			return err
		}
		switch logical {
		case nativeRPMDatabaseMain:
			haveMain = true
			if identity.Device != w.main.Device || identity.Inode != w.main.Inode || identity.Mode != w.main.Mode || identity.UID != w.main.UID || identity.GID != w.main.GID || identity.Links != w.main.Links {
				return errors.New("RPM replaced its approved SQLite database inode")
			}
		case nativeRPMTransactionLockPath:
			haveLock = true
			if identity != w.lock {
				return errors.New("RPM native lock changed during database writes")
			}
		case nativeRPMDatabaseMarker:
			haveMarker = true
			if !markerPresent || identity != marker.Identity {
				return errors.New("RPM relocation marker changed during database writes")
			}
		}
	}
	if !haveMain || !haveLock || haveMarker != markerPresent {
		return errors.New("RPM native database or lock disappeared")
	}
	return nil
}

func releaseNativeRPMDatabaseForGuard(ctx context.Context, c *nativeRPMConsumerCustody, g *nativeRPMGuardProcess) error {
	if c == nil || c.source == nil || c.source.transaction != nil || c.source.root != "/" || c.source.closed || g == nil || g.authorized {
		return errors.New("RPM SQLite transition requires live unused custody")
	}
	if err := c.Revalidate(ctx); err != nil {
		return err
	}
	if err := g.Revalidate(ctx); err != nil {
		return err
	}
	s := c.source
	original, ok := s.images[nativeRPMDatabaseMain]
	if !ok {
		return errors.New("RPM SQLite transition lacks the authenticated original database")
	}
	d := s.dirs[nativeRPMDatabaseDirectory]
	if d == nil {
		return errors.New("RPM SQLite transition lost its held database directory")
	}
	mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_ONLYDIR)
	wd, err := unix.InotifyAddWatch(s.watch, fmt.Sprintf("/proc/self/fd/%d", d.fd), mask)
	if err != nil {
		return err
	}
	transition := &nativeRPMDatabaseWriteSet{wd, original.Identity, g.ready.Lock}
	if err := transition.revalidate(s); err != nil {
		return err
	}
	if err := s.events(); err != nil {
		return err
	}
	// Releasing exactly these two OFD locks permits SQLite writes. The different
	// native lock remains owned by the waiting direct child, checked on both sides.
	for _, name := range []string{nativeRPMDatabaseMain, nativeRPMDatabaseMain + "-shm"} {
		file := s.files[name]
		if file == nil {
			if name == nativeRPMDatabaseMain+"-shm" && s.absent[name] {
				continue
			}
			return errors.New("RPM SQLite exclusion descriptor is absent")
		}
		if err := g.Revalidate(ctx); err != nil {
			return err
		}
		unlock := unix.Flock_t{Type: unix.F_UNLCK, Whence: io.SeekStart, Start: 0, Len: 0}
		if err := unix.FcntlFlock(file.Fd(), unix.F_OFD_SETLK, &unlock); err != nil {
			return err
		}
	}
	if err := g.Revalidate(ctx); err != nil {
		return err
	}
	s.transaction = transition
	return c.Revalidate(ctx)
}
