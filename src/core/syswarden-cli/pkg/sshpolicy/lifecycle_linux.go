//go:build linux

package sshpolicy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"reflect"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const sshLifecycleDirectory = "/root"

type sshLifecyclePurpose uint8

const (
	sshMutationLifecycle sshLifecyclePurpose = iota
	privateRemovalLifecycle
	productRemovalLifecycle
)

// RemovalLifecycle owns a flock on the existing protected /root inode.
// Removal acquires it exclusively before publishing its durable barrier. Every
// target SSH mutator first acquires a shared lease, then checks that barrier,
// and retains the lease through its final acceptance and closure boundary.
// No lock file is created. Kernel ownership ends on process exit or crash.
type RemovalLifecycle struct {
	mu              sync.Mutex
	root, directory *os.File
	uid             int
	identity        sshDirectoryIdentity
	mount           uint64
	closed          bool
	purpose         sshLifecyclePurpose
	absenceContext  context.Context
}

func AcquireRemovalLifecycle(ctx context.Context) (*RemovalLifecycle, error) {
	return acquireSSHLifecycle(ctx, privateRemovalLifecycle)
}

// AcquireProductRemovalLifecycle also admits an existing root-owned, group-root
// mode-0550 home for an exclusive, absence-only inspection of SSH state.
func AcquireProductRemovalLifecycle(ctx context.Context) (*RemovalLifecycle, error) {
	return acquireSSHLifecycle(ctx, productRemovalLifecycle)
}

// AcquireActivationEffectLifecycle shares the existing removal boundary for the
// duration of an approved host effect. It creates no persistent state.
func AcquireActivationEffectLifecycle(ctx context.Context) (*RemovalLifecycle, error) {
	return acquireSSHLifecycle(ctx, sshMutationLifecycle)
}

func acquireSSHMutationLifecycle(ctx context.Context) (*RemovalLifecycle, error) {
	return acquireSSHLifecycle(ctx, sshMutationLifecycle)
}

func acquireSSHLifecycle(ctx context.Context, purpose sshLifecyclePurpose) (*RemovalLifecycle, error) {
	if ctx == nil || os.Geteuid() != 0 {
		return nil, ErrInventoryUnsafe
	}
	root, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	lease, err := openSSHLifecycle(ctx, root, 0, purpose)
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return lease, nil
}

// A successful private opener takes ownership of root. Failed acquisition only
// closes its newly opened directory; the caller still owns root.
func openSSHLifecycle(ctx context.Context, root *os.File, uid int, purpose sshLifecyclePurpose) (_ *RemovalLifecycle, err error) {
	if ctx == nil || root == nil || uid < 0 || purpose > productRemovalLifecycle {
		return nil, ErrInventoryUnsafe
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reader := inventoryReader{root: root, uid: uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
	directory, err := reader.openDirectory(sshLifecycleDirectory)
	if err != nil || directory == nil {
		return nil, errors.Join(ErrInventoryUnsafe, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, directory.Close())
		}
	}()
	identity, identityErr := sshDirectoryImage(directory, uid)
	if identityErr != nil {
		return nil, identityErr
	}
	lease := &RemovalLifecycle{root: root, directory: directory, uid: uid, purpose: purpose, identity: identity}
	if err := identity.validate(uid, true); err != nil {
		_, accessACL := identity.Attributes["system.posix_acl_access"]
		_, defaultACL := identity.Attributes["system.posix_acl_default"]
		if purpose != productRemovalLifecycle || identity.Mode&07777 != 0550 || int64(identity.GID) != int64(uid) ||
			accessACL || defaultACL || identity.validate(uid, false) != nil {
			return nil, fmt.Errorf("SSH/removal coordination requires a protected root-owned /root directory: %w", err)
		}
		lease.absenceContext = ctx
	}
	mode := unix.LOCK_SH
	if purpose != sshMutationLifecycle {
		mode = unix.LOCK_EX
	}
	if err := unix.Flock(int(directory.Fd()), mode|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("SSH and removal lifecycles are busy: %w", err)
	}
	lease.mount, err = sshLifecycleMount(directory)
	if err != nil {
		return nil, err
	}
	if err := lease.Revalidate(); err != nil {
		return nil, err
	}
	if purpose == sshMutationLifecycle {
		if err := lease.RequireNoRemoval(); err != nil {
			return nil, err
		}
	}
	return lease, nil
}

func sshLifecycleMount(file *os.File) (uint64, error) {
	if file == nil {
		return 0, ErrInventoryClosed
	}
	var state unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &state); err != nil || state.Mask&unix.STATX_MNT_ID == 0 || state.Mnt_id == 0 {
		return 0, errors.Join(ErrInventoryUnsafe, err)
	}
	return state.Mnt_id, nil
}

func (l *RemovalLifecycle) revalidateLocked() (err error) {
	if l == nil || l.closed || l.root == nil || l.directory == nil {
		return ErrInventoryClosed
	}
	if l.absenceContext != nil {
		ctx, cancel := context.WithTimeout(l.absenceContext, 2*time.Minute)
		defer cancel()
		if _, _, err := inspectSSHRemovalInventory(ctx, l.root, l.uid, true); err != nil {
			return err
		}
	}
	reader := inventoryReader{root: l.root, uid: l.uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
	current, err := reader.openDirectory(sshLifecycleDirectory)
	if err != nil || current == nil {
		return errors.Join(ErrInventoryChanged, err)
	}
	defer func() { err = errors.Join(err, current.Close()) }()
	named, err := sshDirectoryImage(current, l.uid)
	held, heldErr := sshDirectoryImage(l.directory, l.uid)
	mount, mountErr := sshLifecycleMount(current)
	heldMount, heldMountErr := sshLifecycleMount(l.directory)
	if err != nil || heldErr != nil || mountErr != nil || heldMountErr != nil || mount != l.mount || heldMount != l.mount || !reflect.DeepEqual(named, l.identity) || !reflect.DeepEqual(held, l.identity) {
		return errors.Join(ErrInventoryChanged, err, heldErr, mountErr, heldMountErr)
	}
	return nil
}

func (l *RemovalLifecycle) Revalidate() error {
	if l == nil {
		return ErrInventoryClosed
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.revalidateLocked()
}

func (l *RemovalLifecycle) RequireNoRemoval() error {
	if l == nil {
		return ErrInventoryClosed
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.revalidateLocked(); err != nil {
		return err
	}
	for _, name := range []string{"/var/lib/syswarden/removal-in-progress-v1", "/var/lib/syswarden/removal-in-progress-v1.new", "/var/lib/.syswarden-removal-finalizing-v1", "/var/lib/.syswarden-removal-finalizing-v1.new", "/var/lib/syswarden/removed-awaiting-purge-v1"} {
		reader := inventoryReader{root: l.root, uid: l.uid, state: inventorySnapshot{nodes: map[string]inventoryStamp{}}}
		parent, err := reader.openDirectory(path.Dir(name))
		if err != nil {
			return err
		}
		if parent == nil {
			continue
		}
		var state unix.Stat_t
		statErr := unix.Fstatat(int(parent.Fd()), path.Base(name), &state, unix.AT_SYMLINK_NOFOLLOW)
		closeErr := parent.Close()
		if closeErr != nil {
			return closeErr
		}
		if !errors.Is(statErr, unix.ENOENT) {
			return errors.Join(fmt.Errorf("SSH mutation is refused while product removal is pending"), statErr)
		}
	}
	return l.revalidateLocked()
}

func (l *RemovalLifecycle) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	var err error
	if l.directory != nil {
		err = errors.Join(unix.Flock(int(l.directory.Fd()), unix.LOCK_UN), l.directory.Close())
	}
	if l.root != nil {
		err = errors.Join(err, l.root.Close())
	}
	return err
}

func openSSHMutatingAccessSession(ctx context.Context, plan, enrollment string) (_ *sshAccessSession, err error) {
	lease, err := acquireSSHMutationLifecycle(ctx)
	if err != nil {
		return nil, err
	}
	s, err := openSSHAccessSession(ctx, plan, enrollment)
	if err != nil {
		return s, errors.Join(err, lease.Close())
	}
	originalCheck, originalClose := s.check, s.close
	s.check = func() error { return errors.Join(lease.RequireNoRemoval(), originalCheck()) }
	s.close = func() error { return errors.Join(originalClose(), lease.RequireNoRemoval(), lease.Close()) }
	return s, nil
}

func openSSHMutatingRestoredAccessSession(ctx context.Context, plan, recovery, enrollment string) (_ *sshAccessSession, err error) {
	lease, err := acquireSSHMutationLifecycle(ctx)
	if err != nil {
		return nil, err
	}
	s, err := openSSHRestoredAccessSession(ctx, plan, recovery, enrollment)
	if err != nil {
		return s, errors.Join(err, lease.Close())
	}
	originalCheck, originalClose := s.check, s.close
	s.check = func() error { return errors.Join(lease.RequireNoRemoval(), originalCheck()) }
	s.close = func() error { return errors.Join(originalClose(), lease.RequireNoRemoval(), lease.Close()) }
	return s, nil
}

func openSSHMutatingRecoverySession(ctx context.Context) (_ *sshRecoverySession, err error) {
	lease, err := acquireSSHMutationLifecycle(ctx)
	if err != nil {
		return nil, err
	}
	s, err := openSSHRecoverySession(ctx)
	if err != nil {
		return s, errors.Join(err, lease.Close())
	}
	originalCheck, originalClose := s.check, s.close
	s.check = func() error { return errors.Join(lease.RequireNoRemoval(), originalCheck()) }
	s.close = func() error { return errors.Join(originalClose(), lease.RequireNoRemoval(), lease.Close()) }
	return s, nil
}
