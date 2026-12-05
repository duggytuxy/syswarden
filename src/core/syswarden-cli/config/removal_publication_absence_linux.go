//go:build linux

package config

import (
	"context"
	"errors"
)

// BorrowActivationAbsence observes the fixed existing policy and absent
// activation state under this original owner's already-held publication flock.
// It never reacquires, duplicates, transfers or unlocks that flock. The borrow
// is keeper-local: it cannot authorize an outside observer from a digest or
// serialized record. Every attempt is one-shot, including a failed capture.
func (held *RemovalPublication) BorrowActivationAbsence(ctx context.Context) (*ActivationAbsence, error) {
	if held == nil || held.path != "/etc/syswarden/config" || held.uid != 0 {
		return nil, errors.New("removal activation absence requires the original fixed-root publication owner")
	}
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	return held.borrowActivationAbsentAt(ctx, store)
}

func (held *RemovalPublication) borrowActivationAbsentAt(ctx context.Context, store activationApprovalStore) (*ActivationAbsence, error) {
	if held == nil || held.owner != held || held.absenceAttempted || held.absence != nil || held.uid != store.uid {
		return nil, errors.New("removal activation absence requires an unused original publication owner")
	}
	if err := held.Revalidate(ctx); err != nil {
		return nil, err
	}
	held.absenceAttempted = true
	borrowed := &ActivationAbsence{borrowed: held, failed: true}
	held.absence = borrowed
	policy, err := CaptureActivationPolicy(ctx, held.path)
	if err != nil {
		return borrowed, err
	}
	identity, err := activationDirectoryFrom(policy.snapshot.configRootInfo, held.uid)
	if err != nil || identity != held.identity {
		return borrowed, errors.Join(errors.New("removal activation policy does not belong to the retained publication inode"), err)
	}
	if err := held.Revalidate(ctx); err != nil {
		return borrowed, err
	}
	borrowed.observation, err = policy.observeActivationAbsentAt(ctx, store)
	if err != nil {
		return borrowed, err
	}
	// The existing observation retains the original absence ancestor. It has no
	// lease ownership, and remains bound to this same held publication object.
	if err := held.Revalidate(ctx); err != nil {
		return borrowed, err
	}
	borrowed.failed = false
	if err := borrowed.Revalidate(ctx); err != nil {
		return borrowed, err
	}
	return borrowed, nil
}

func (absence *ActivationAbsence) originalBorrow() bool {
	if absence == nil || absence.borrowed == nil || absence.lease != nil {
		return false
	}
	held := absence.borrowed
	return held.owner == held && held.absenceAttempted && held.absence == absence && held.lease != nil
}
