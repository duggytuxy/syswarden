//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// The attempt retains the actual writable image and temporary write lease.
// It is mechanics only: the caller must own and durably record its exact
// approved effect before commit. No record or callback reconstructs this owner.
// All post-open failures return the same partial owner for deliberate closure.
type nativeExecutableFenceAttempt struct {
	owner                                                     *nativeExecutableFenceAttempt
	image                                                     *nativeHistoricalExecutable
	signals                                                   chan os.Signal
	leaseHeld, commitAttempted, committed, closed             bool
	modeApplied, modeSynced                                   bool
	restoreAttempted, restoreApplied, restoreSynced, restored bool
	physical                                                  nativeActivationRuntimeFile
	physicalErr                                               error
	// Only the removal-only path retains a lease across mode restoration.
	// Once a break is observed it cannot be repaired by reacquiring a lease.
	retainingLease        bool
	leaseFailure          error
	retainedCommitStarted bool
}

func fixedNativeExecutableFencePath(name string) bool {
	return name == qualificationPackageCLIPath || name == "opt/syswarden/bin/syswarden-tui" || name == nativeActivationCorePath
}

func prepareNativeExecutableFence(ctx context.Context, host, name string, expected nativeActivationRuntimeFile) (attempt *nativeExecutableFenceAttempt, result error) {
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host || !fixedNativeExecutableFencePath(name) || !validSHA256(expected.SHA256) {
		return nil, errors.New("native executable fence requires an exact fixed source")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	identity := expected.Identity
	if identity.Mode != syscall.S_IFREG|0750 && identity.Mode != syscall.S_IFREG|0755 || identity.UID != uint32(os.Geteuid()) || identity.GID != uint32(os.Getegid()) || identity.Links != 1 {
		return attempt, errors.New("historical executable source ownership is unsafe")
	} // #nosec G115 -- native uid/gid representation
	root, err := os.OpenRoot(host)
	if err != nil {
		return attempt, err
	}
	owner := &nativeHistoricalExecutable{root: root, path: name, original: expected}
	attempt = &nativeExecutableFenceAttempt{image: owner}
	attempt.owner = attempt
	// Validate protected, no-follow ancestry before any writable open.
	parts := []string{"opt", "opt/syswarden", "opt/syswarden/bin"}
	for _, part := range parts {
		info, err := root.Lstat(part)
		if err != nil {
			return attempt, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode().Perm()&0022 != 0 || st.Uid != identity.UID || st.Gid != identity.GID {
			return attempt, errors.New("historical executable ancestry is unsafe")
		}
	}
	probe, err := root.OpenFile(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return attempt, err
	}
	var fs unix.Statfs_t
	statErr := unix.Fstatfs(int(probe.Fd()), &fs)
	info, infoErr := probe.Stat()
	closeErr := probe.Close()
	if statErr != nil || infoErr != nil || closeErr != nil || !historicalNativeFilesystem(fs.Type) {
		return attempt, errors.Join(errors.New("historical executable filesystem has no qualified exclusion contract"), statErr, infoErr, closeErr)
	}
	if apkTransitionStat(info.Sys().(*syscall.Stat_t)) != identity {
		return attempt, errors.New("historical executable source identity changed")
	}
	owner.file, err = root.OpenFile(name, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return attempt, errors.Join(errors.New("historical source executable is in use or cannot be fenced"), err)
	}
	actual, err := historicalNativeFile(owner.file)
	if err != nil || actual != expected {
		return attempt, errors.Join(errors.New("historical executable differs from authenticated original"), err)
	}
	if err := attestHistoricalNativeExecExclusion(ctx, owner.file); err != nil {
		return attempt, err
	}
	// A write lease independently rejects preexisting read/execution handles,
	// including handles exempted from deny_write_access by pre-content fanotify.
	attempt.signals = make(chan os.Signal, 1)
	signal.Notify(attempt.signals, syscall.SIGIO)
	if _, err := unix.FcntlInt(owner.file.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		return attempt, errors.Join(errors.New("historical executable has concurrent open handles or unsupported leases"), err)
	}
	attempt.leaseHeld = true
	if err := attempt.unbroken(ctx); err != nil {
		return attempt, err
	}
	return attempt, nil
}

func (a *nativeExecutableFenceAttempt) original() bool {
	return a != nil && a.owner == a && !a.closed && a.image != nil && a.image.root != nil
}

func (a *nativeExecutableFenceAttempt) unbroken(ctx context.Context) error {
	if a != nil && a.retainingLease {
		return a.unbrokenRetainedLease(ctx)
	}
	if !a.original() || a.image.file == nil || !a.leaseHeld || a.signals == nil || ctx == nil {
		return errors.New("native executable fence lost its original temporary lease")
	}
	kind, err := unix.FcntlInt(a.image.file.Fd(), unix.F_GETLEASE, 0)
	if err != nil || kind != unix.F_WRLCK {
		return errors.Join(errors.New("historical executable lease break refuses native dispatch"), err)
	}
	select {
	case <-a.signals:
		return errors.New("historical executable open raced with the fence")
	default:
	}
	return ctx.Err()
}

// commit is called only after the original caller's concrete durable intent
// receipt is validated. It never restores an incomplete or ambiguous effect.
func (a *nativeExecutableFenceAttempt) commit(ctx context.Context) (result error) {
	defer func() {
		if a != nil && a.owner == a && a.image != nil && a.image.file != nil && a.commitAttempted {
			a.physical, a.physicalErr = historicalNativeFile(a.image.file)
		}
	}()
	if err := a.changeFenceMode(ctx); err != nil {
		return err
	}
	if err := a.syncFenceMode(); err != nil {
		return err
	}
	owner := a.image
	expected := owner.original
	var err error
	owner.fenced, err = historicalNativeFile(owner.file)
	if err != nil {
		return err
	}
	normalized := owner.fenced
	normalized.Identity.Mode = expected.Identity.Mode
	normalized.Identity.ChangedSec = expected.Identity.ChangedSec
	normalized.Identity.ChangedNS = expected.Identity.ChangedNS
	if normalized != expected {
		return errors.New("historical fence changed more than exact execute permissions")
	}
	if err := a.unbroken(ctx); err != nil {
		return err
	}
	if err := a.releaseLease(); err != nil {
		return err
	}
	if err := owner.Validate(false); err != nil {
		return err
	}
	a.committed = true
	return nil
}

// Separate real mode and sync stages make partial physical state explicit.
// Only commit is used by production callers after their concrete intent check.
func (a *nativeExecutableFenceAttempt) changeFenceMode(ctx context.Context) error {
	if !a.original() || a.commitAttempted || a.committed {
		return errors.New("native executable fence is not its original unused attempt")
	}
	if err := a.unbroken(ctx); err != nil {
		return err
	}
	a.commitAttempted = true
	if err := a.image.file.Chmod(os.FileMode(a.image.original.Identity.Mode &^ 0111 & 0777)); err != nil {
		return err
	}
	a.modeApplied = true
	return nil
}
func (a *nativeExecutableFenceAttempt) syncFenceMode() error {
	if !a.original() || !a.commitAttempted || !a.modeApplied || a.modeSynced {
		return errors.New("native executable mode sync is not its original applied effect")
	}
	if err := a.image.file.Sync(); err != nil {
		return err
	}
	a.modeSynced = true
	return nil
}

func (a *nativeExecutableFenceAttempt) releaseLease() error {
	if !a.original() {
		return errors.New("copied or closed native executable fence cannot release its lease")
	}
	if a.leaseHeld {
		if _, err := unix.FcntlInt(a.image.file.Fd(), unix.F_SETLEASE, unix.F_UNLCK); err != nil {
			return err
		}
		a.leaseHeld = false
	}
	if a.signals != nil {
		signal.Stop(a.signals)
		a.signals = nil
	}
	return nil
}

// close is deliberately effect-free. The removal owner calls it only after
// its exact restoration is settled or its retained recovery debt is handed off
// through a separately authorized path. Historical callers preserve their own
// existing close-without-restoration behavior.
func (a *nativeExecutableFenceAttempt) close() error {
	if a == nil {
		return nil
	}
	if a.owner != a {
		return errors.New("copied native executable fence cannot close its original image")
	}
	if a.closed {
		return nil
	}
	err := a.releaseLease()
	err = errors.Join(err, a.image.Close())
	if a.signals != nil {
		signal.Stop(a.signals)
		a.signals = nil
	}
	a.closed = true
	return err
}

// restore changes only the exact original mode on the same retained inode.
// The concrete removal caller must first hold its fresh durable restoration
// receipt and unchanged original stopped-native and manager owners.
func (a *nativeExecutableFenceAttempt) restore(ctx context.Context) (result error) {
	if err := a.changeRestoreMode(ctx); err != nil {
		return err
	}
	owner := a.image
	defer func() { a.physical, a.physicalErr = historicalNativeFile(owner.file) }()
	if err := a.syncRestoreMode(); err != nil {
		return err
	}
	actual, err := historicalNativeFile(owner.file)
	if err != nil {
		return err
	}
	normalized := actual
	normalized.Identity.ChangedSec = owner.original.Identity.ChangedSec
	normalized.Identity.ChangedNS = owner.original.Identity.ChangedNS
	if normalized != owner.original {
		return errors.New("native executable restoration changed more than its exact original mode")
	}
	owner.fenced = actual
	if err := owner.Validate(false); err != nil {
		return err
	}
	a.restored = true
	return ctx.Err()
}

func (a *nativeExecutableFenceAttempt) changeRestoreMode(ctx context.Context) (result error) {
	if !a.original() || !a.committed || a.leaseHeld || a.restoreAttempted || a.restored || ctx == nil {
		return errors.New("native executable restoration is not its original settled fence")
	}
	if err := errors.Join(ctx.Err(), a.image.Validate(false)); err != nil {
		return err
	}
	owner := a.image
	if owner.fenced.Identity.Mode != owner.original.Identity.Mode&^0111 {
		return errors.New("native executable restoration refuses an ambiguous physical mode")
	}
	a.restoreAttempted = true
	defer func() {
		if result != nil {
			a.physical, a.physicalErr = historicalNativeFile(owner.file)
		}
	}()
	if err := owner.file.Chmod(os.FileMode(owner.original.Identity.Mode & 0777)); err != nil {
		return err
	}
	a.restoreApplied = true
	return nil
}
func (a *nativeExecutableFenceAttempt) syncRestoreMode() error {
	if !a.original() || !a.restoreAttempted || !a.restoreApplied || a.restoreSynced {
		return errors.New("native executable restoration sync is not its original applied effect")
	}
	if err := a.image.file.Sync(); err != nil {
		return err
	}
	a.restoreSynced = true
	return nil
}
