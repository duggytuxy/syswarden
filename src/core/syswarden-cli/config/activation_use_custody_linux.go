//go:build linux

package config

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

// ActivationUseCustody excludes cooperating TOML writers, new approvals and
// approval retirement throughout one approved command. Nested consumers may
// retain shared custody of the same exact authority. This is not serialization
// of host effects or proof of runtime health, crash recovery or SSH access.
// One command owns this handle; it must not call its methods concurrently.
type ActivationUseCustody struct {
	policy      *ActivationPolicy
	approval    *ActivationApproval
	policyLease *activationPolicyLease
	root        *os.Root
	file        *os.File
	lock        activationFileIdentity
	closed      bool
	failed      bool
}

// VerifyApplied checks the original completion record under the command's
// existing shared lease. A scheduled refresh may run after a completed install
// or reload. A pending approval still belongs to the activation workflow.
func (owner *ActivationUseCustody) VerifyApplied(ctx context.Context) error {
	if err := owner.Revalidate(ctx); err != nil {
		return err
	}
	if !owner.approval.applied {
		return errors.New("feed refresh requires a completed configuration activation")
	}
	return nil
}

// HoldApprovedUse opens existing records only. It never creates or repairs a
// lock, approval or application record, and requires the exact selected review.
func (policy *ActivationPolicy) HoldApprovedUse(ctx context.Context, expected string) (*ActivationUseCustody, error) {
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	if policy == nil || policy.root != "/etc/syswarden/config" {
		return nil, errors.New("production activation custody requires the fixed configuration root")
	}
	return policy.holdApprovedUseAt(ctx, store, expected)
}

func (policy *ActivationPolicy) holdApprovedUseAt(ctx context.Context, store activationApprovalStore, expected string) (_ *ActivationUseCustody, result error) {
	if !activationHex(expected) {
		return nil, errors.New("activation custody requires the exact original approval")
	}
	owner := &ActivationUseCustody{policy: policy}
	defer func() {
		if result != nil {
			result = errors.Join(result, owner.Close())
		}
	}()
	var err error
	owner.policyLease, err = policy.lockActivationPolicy(ctx, store.uid, unix.LOCK_SH)
	if err != nil {
		return nil, err
	}
	owner.approval, err = policy.verifyApprovedAt(ctx, store)
	if err != nil {
		return nil, err
	}
	if owner.approval.digest != expected {
		return nil, errors.New("activation approval changed before custody")
	}
	var directory activationDirectoryIdentity
	owner.root, directory, err = openActivationDirectory(store.path, store.uid)
	if err != nil {
		return nil, err
	}
	if directory != owner.approval.directory {
		return nil, errors.New("activation store changed before command custody")
	}
	owner.file, err = owner.root.OpenFile(activationLockName, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := owner.file.Stat()
	if err != nil {
		return nil, err
	}
	owner.lock, err = activationFileFrom(info, nil, store.uid, 0)
	if err != nil || owner.lock.Mode != 0600 {
		return nil, errors.Join(errors.New("activation custody requires the original private publication lock"), err)
	}
	if err := unix.Flock(int(owner.file.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return nil, errors.New("activation publication, preservation or retirement already holds custody")
	}
	if err := owner.Revalidate(ctx); err != nil {
		return nil, err
	}
	return owner, nil
}

func (owner *ActivationUseCustody) Revalidate(ctx context.Context) error {
	if owner == nil || owner.closed || owner.failed || owner.policy == nil || owner.approval == nil || owner.policyLease == nil || owner.root == nil || owner.file == nil {
		return errors.New("activation command custody is unavailable")
	}
	if err := owner.policy.Revalidate(ctx); err != nil {
		return err
	}
	if err := owner.approval.Revalidate(ctx); err != nil {
		return err
	}
	info, err := owner.file.Stat()
	if err != nil {
		return err
	}
	held, err := activationFileFrom(info, nil, owner.approval.store.uid, 0)
	if err != nil || held != owner.lock {
		return errors.Join(errors.New("held activation command lock changed"), err)
	}
	raw, current, err := readActivationFile(owner.root, activationLockName, owner.approval.store.uid, 0)
	if err != nil || len(raw) != 0 || current != owner.lock {
		return errors.Join(errors.New("activation command lock was substituted"), err)
	}
	return errors.Join(owner.approval.Revalidate(ctx), owner.policy.Revalidate(ctx))
}

// MarkApplied is reserved for completion of the owning approved operation.
// Nested reloads of an install approval must not call it. If shared readers
// still exist, nonblocking conversion refuses completion. Linux lock conversion
// is not atomic, so identity and authority are rechecked after conversion and
// an unsuccessful conversion poisons this handle until Close.
func (owner *ActivationUseCustody) MarkApplied(ctx context.Context) (result error) {
	if err := owner.Revalidate(ctx); err != nil {
		return err
	}
	if owner.approval.applied {
		return owner.Revalidate(ctx)
	}
	defer func() {
		if result != nil {
			owner.failed = true
		}
	}()
	if err := unix.Flock(int(owner.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("activation completion requires all nested consumers to release custody")
	}
	if err := owner.Revalidate(ctx); err != nil {
		return err
	}
	if err := owner.approval.markAppliedLocked(ctx, defaultConfigReplacementOps()); err != nil {
		return err
	}
	current, err := owner.policy.verifyApprovedAt(ctx, owner.approval.store)
	if err != nil {
		return err
	}
	if current.digest != owner.approval.digest || current.identity != owner.approval.identity || !current.applied {
		return errors.New("activation completion did not retain original approval")
	}
	owner.approval = current
	return owner.Revalidate(ctx)
}

func (owner *ActivationUseCustody) Close() error {
	if owner == nil || owner.closed {
		return nil
	}
	owner.closed = true
	var err error
	if owner.file != nil {
		err = errors.Join(err, owner.file.Close())
	}
	if owner.root != nil {
		err = errors.Join(err, owner.root.Close())
	}
	return errors.Join(err, owner.policyLease.Close())
}
