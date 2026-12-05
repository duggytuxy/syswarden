//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const openRCWireGuardMutexDirectory = "run/openrc/exclusive"

// This native OpenRC mutex excludes starts only while this process holds it.
// It is not a persistent fence and cannot authorize policy publication alone.
// Fresh acquisition never adopts an existing entry. A separate reviewed recovery
// may acquire its exact native mutex inode without truncation.
type openRCWireGuardMutex struct {
	mu                       sync.Mutex
	host                     nativeOpenRCObserver
	root, directory          *os.Root
	parent, file             *os.File
	identity, parentIdentity os.FileInfo
	mount                    uint64
	held, closed             bool
}

func acquireOpenRCWireGuardMutex(ctx context.Context, host nativeOpenRCObserver) (_ *openRCWireGuardMutex, result error) {
	return acquireOpenRCWireGuardMutexAt(ctx, host, nil)
}

// Recovery may select an already reviewed, exact empty native mutex inode.
// This follows OpenRC's fixed service-lock protocol, never a configuration
// ownership claim. It does not truncate the entry or bypass a live holder.
func acquireOpenRCWireGuardMutexAt(ctx context.Context, host nativeOpenRCObserver, expected os.FileInfo) (_ *openRCWireGuardMutex, result error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("OpenRC WireGuard mutex requires a live context")
	}
	root, err := os.OpenRoot(host.root)
	if err != nil {
		return nil, err
	}
	lease := &openRCWireGuardMutex{host: host, root: root}
	defer func() {
		if result != nil {
			result = errors.Join(result, lease.Close())
		}
	}()
	reader := nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
	info, err := root.Stat(".")
	if err != nil || !reader.trusted(info, true, false) {
		return nil, errors.Join(errors.New("unsafe OpenRC WireGuard mutex root"), err)
	}
	lease.directory, err = reader.directory(openRCWireGuardMutexDirectory)
	if err != nil {
		return nil, err
	}
	lease.parent, err = lease.directory.Open(".")
	if err != nil {
		return nil, err
	}
	lease.parentIdentity, err = lease.parent.Stat()
	if err != nil {
		return nil, err
	}
	lease.mount, err = openRCWireGuardMutexMount(lease.parent)
	if err != nil {
		return nil, err
	}
	flags := os.O_CREATE | os.O_EXCL | os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if expected != nil {
		flags = os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	}
	lease.file, err = lease.directory.OpenFile(ownedOpenRCWireGuardService, flags, 0600)
	if err != nil {
		return nil, err
	}
	lease.identity, err = lease.file.Stat()
	if err != nil {
		return nil, err
	}
	if expected != nil && !sameWireGuardDefinitionIdentity(expected, lease.identity) {
		return nil, errors.New("reviewed OpenRC WireGuard mutex changed before acquisition")
	}
	if err := unix.Flock(int(lease.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		// Another native OpenRC process may have opened the just-created entry.
		// Without the lock, never unlink a name that process could be using.
		return nil, errors.New("OpenRC WireGuard native mutex is already held")
	}
	lease.held = true
	if err := lease.Revalidate(ctx); err != nil {
		return nil, err
	}
	return lease, nil
}

func openRCWireGuardMutexMount(file *os.File) (uint64, error) {
	var st unix.Statx_t
	if file == nil {
		return 0, errors.New("missing OpenRC WireGuard mutex parent")
	}
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW,
		unix.STATX_MNT_ID, &st); err != nil {
		return 0, err
	}
	if st.Mask&unix.STATX_MNT_ID == 0 || st.Mnt_id == 0 {
		return 0, errors.New("OpenRC WireGuard mutex mount is unavailable")
	}
	return st.Mnt_id, nil
}

func (lease *openRCWireGuardMutex) revalidateLocked() (result error) {
	if lease.closed || !lease.held || lease.file == nil || lease.directory == nil || lease.root == nil || lease.parent == nil {
		return errors.New("OpenRC WireGuard native mutex is unavailable")
	}
	reader := nativeOpenRCRead{host: lease.host, root: lease.root, proofs: map[string]nativeOpenRCProof{}}
	namedParent, err := reader.directory(openRCWireGuardMutexDirectory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, namedParent.Close()) }()
	namedFile, err := namedParent.Open(".")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, namedFile.Close()) }()
	named, err := namedFile.Stat()
	held, heldErr := lease.parent.Stat()
	mount, mountErr := openRCWireGuardMutexMount(namedFile)
	heldMount, heldMountErr := openRCWireGuardMutexMount(lease.parent)
	if err != nil || heldErr != nil || mountErr != nil || heldMountErr != nil ||
		!reader.trusted(named, true, true) || !reader.trusted(held, true, true) ||
		!os.SameFile(named, lease.parentIdentity) || !os.SameFile(held, lease.parentIdentity) ||
		named.Mode() != lease.parentIdentity.Mode() || held.Mode() != lease.parentIdentity.Mode() ||
		mount != lease.mount || heldMount != lease.mount {
		return errors.Join(errors.New("OpenRC WireGuard mutex parent changed"), err, heldErr, mountErr, heldMountErr)
	}
	named, err = lease.directory.Lstat(ownedOpenRCWireGuardService)
	held, heldErr = lease.file.Stat()
	if err != nil || heldErr != nil {
		return errors.Join(err, heldErr)
	}
	for _, info := range []os.FileInfo{named, held} {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || info.Mode() != 0600 || info.Size() != 0 || st.Uid != lease.host.uid || st.Gid != lease.host.gid || st.Nlink != 1 ||
			!sameWireGuardDefinitionIdentity(lease.identity, info) {
			return errors.New("OpenRC WireGuard mutex identity changed")
		}
	}
	return nil
}

func (lease *openRCWireGuardMutex) Revalidate(ctx context.Context) error {
	if lease == nil || ctx == nil {
		return errors.New("missing OpenRC WireGuard native mutex")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	return lease.revalidateLocked()
}

func (lease *openRCWireGuardMutex) Close() error {
	if lease == nil {
		return nil
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.closed {
		return nil
	}
	var result error
	if lease.held {
		if err := lease.revalidateLocked(); err != nil {
			result = err
		} else {
			// Native OpenRC releases this same fixed name before closing its flock.
			// Remove only our still-held, exact inode; ambiguous entries survive.
			result = lease.directory.Remove(ownedOpenRCWireGuardService)
		}
	}
	lease.closed = true
	if lease.file != nil {
		result = errors.Join(result, lease.file.Close())
	}
	if lease.parent != nil {
		result = errors.Join(result, lease.parent.Close())
	}
	if lease.directory != nil {
		result = errors.Join(result, lease.directory.Close())
	}
	if lease.root != nil {
		result = errors.Join(result, lease.root.Close())
	}
	return result
}
