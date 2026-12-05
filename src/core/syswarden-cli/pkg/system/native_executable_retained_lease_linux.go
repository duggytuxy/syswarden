//go:build linux

package system

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// unbrokenRetainedLease checks the actual original kernel lease. It never
// reacquires a broken lease or treats restored execute bits as mode exclusion.
// A kernel break or signal is permanent even if F_GETLEASE later changes back.
// Cancellation alone does not describe the kernel lease as broken.
func (a *nativeExecutableFenceAttempt) unbrokenRetainedLease(ctx context.Context) error {
	if !a.original() || !a.retainingLease || a.image.file == nil || ctx == nil {
		return errors.New("retained executable lease lacks its original live owner")
	}
	if a.leaseFailure != nil {
		return a.leaseFailure
	}
	if !a.leaseHeld || a.signals == nil {
		a.leaseFailure = errors.New("retained executable lease was released before its exclusion boundary")
		return a.leaseFailure
	}
	kind, err := unix.FcntlInt(a.image.file.Fd(), unix.F_GETLEASE, 0)
	if err != nil || kind != unix.F_WRLCK {
		a.leaseFailure = errors.Join(errors.New("retained executable lease was broken or downgraded"), err)
		return a.leaseFailure
	}
	select {
	case <-a.signals:
		a.leaseFailure = errors.New("retained executable lease received a break notification")
		return a.leaseFailure
	default:
	}
	return ctx.Err()
}

func (a *nativeExecutableFenceAttempt) observeRetainedPhysical() {
	if a != nil && a.owner == a && a.image != nil && a.image.file != nil {
		a.physical, a.physicalErr = historicalNativeFile(a.image.file)
	}
}

// selectRetainedLease makes acquisition of all three original leases possible
// before any mode effect. It observes actual custody and changes no file mode.
func (a *nativeExecutableFenceAttempt) selectRetainedLease(ctx context.Context) error {
	if !a.original() || a.commitAttempted || a.committed || a.retainingLease || a.retainedCommitStarted {
		return errors.New("retained executable selection requires its unused original lease")
	}
	a.retainingLease = true
	return a.unbrokenRetainedLease(ctx)
}

// changeFenceModeRetainingLease is removal mechanics, not an approval issuer.
// Its concrete caller first obtains the original durable fence-intent receipt.
// Unlike historical commit, this path keeps the same write lease until the
// separate terminal retirement and abort-only owner has ended its obligation.
func (a *nativeExecutableFenceAttempt) changeFenceModeRetainingLease(ctx context.Context) (result error) {
	if !a.original() || a.commitAttempted || a.committed || a.retainedCommitStarted {
		return errors.New("retained executable commit requires its unused original attempt")
	}
	if !a.retainingLease {
		if err := a.selectRetainedLease(ctx); err != nil {
			a.retainedCommitStarted = true
			return err
		}
	}
	a.retainedCommitStarted = true
	defer a.observeRetainedPhysical()
	return a.changeFenceMode(ctx)
}

func (a *nativeExecutableFenceAttempt) commitRetainingLease(ctx context.Context) (result error) {
	defer a.observeRetainedPhysical()
	if err := a.changeFenceModeRetainingLease(ctx); err != nil {
		return err
	}
	if err := a.syncFenceMode(); err != nil {
		return err
	}
	actual, err := historicalNativeFile(a.image.file)
	if err != nil {
		return err
	}
	normalized := actual
	normalized.Identity.Mode = a.image.original.Identity.Mode
	normalized.Identity.ChangedSec = a.image.original.Identity.ChangedSec
	normalized.Identity.ChangedNS = a.image.original.Identity.ChangedNS
	if actual.Identity.Mode != a.image.original.Identity.Mode&^0111 || normalized != a.image.original {
		return errors.New("retained executable fence changed more than its exact execute bits")
	}
	a.image.fenced = actual
	// Validate reads the retained file and lstats its name. It does not reopen.
	if err := a.image.Validate(false); err != nil {
		return err
	}
	if err := a.unbrokenRetainedLease(ctx); err != nil {
		return err
	}
	a.committed = true
	return nil
}

// This stage exists separately so actual chmod/fsync cuts remain observable.
// The caller must have a fresh original restoration-intent receipt. The mode
// may already be executable on any later error; no automatic re-fence occurs.
func (a *nativeExecutableFenceAttempt) changeRestoreModeRetainingLease(ctx context.Context) (result error) {
	if !a.original() || !a.retainingLease || !a.committed || a.restoreAttempted || a.restored {
		return errors.New("retained executable restoration lacks its original settled fence")
	}
	defer a.observeRetainedPhysical()
	if err := a.unbrokenRetainedLease(ctx); err != nil {
		return err
	}
	if err := a.image.Validate(false); err != nil {
		return err
	}
	if a.image.fenced.Identity.Mode != a.image.original.Identity.Mode&^0111 {
		return errors.New("retained executable restoration refuses ambiguous physical mode")
	}
	// Recheck after descriptor hashing and immediately before the one effect.
	if err := a.unbrokenRetainedLease(ctx); err != nil {
		return err
	}
	a.restoreAttempted = true
	if err := a.image.file.Chmod(os.FileMode(a.image.original.Identity.Mode & 0777)); err != nil {
		return err
	}
	a.restoreApplied = true
	return nil
}

func (a *nativeExecutableFenceAttempt) restoreRetainingLease(ctx context.Context) (result error) {
	if err := a.changeRestoreModeRetainingLease(ctx); err != nil {
		return err
	}
	defer a.observeRetainedPhysical()
	if err := a.syncRestoreMode(); err != nil {
		return err
	}
	actual, err := historicalNativeFile(a.image.file)
	if err != nil {
		return err
	}
	normalized := actual
	normalized.Identity.ChangedSec = a.image.original.Identity.ChangedSec
	normalized.Identity.ChangedNS = a.image.original.Identity.ChangedNS
	if normalized != a.image.original {
		return errors.New("retained executable restoration changed more than the exact original mode")
	}
	a.image.fenced = actual
	if err := a.image.Validate(false); err != nil {
		return err
	}
	if err := a.unbrokenRetainedLease(ctx); err != nil {
		return err
	}
	a.restored = true
	return nil
}
