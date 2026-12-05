//go:build linux

package config

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// ActivationAppliedCustody excludes approval publication and retirement while
// retaining one exact, previously applied install approval. It does not approve
// replacement executables, native effects or runtime health. The native owner
// must separately retain those authorities and its crash-recovery fence.
// This handle has one owner and must not be used concurrently with Close.
type ActivationAppliedCustody struct {
	policy      *ActivationPolicy
	approval    *ActivationApproval
	policyLease *activationPolicyLease
	root        *os.Root
	file        *os.File
	lock        activationFileIdentity
	digest      string
	closed      bool
}

type activationAppliedCustodyWitness struct {
	Schema         string                      `json:"schema"`
	ApprovalSHA256 string                      `json:"approval_sha256"`
	PolicySHA256   string                      `json:"policy_sha256"`
	HostSHA256     string                      `json:"host_sha256"`
	Directory      activationDirectoryIdentity `json:"directory"`
	Approval       activationFileIdentity      `json:"approval"`
	Applied        activationFileIdentity      `json:"applied"`
	Lock           activationFileIdentity      `json:"lock"`
}

// HoldAppliedInstall takes only existing locks and does not create or repair
// records. Inactive, pending and reload-only approvals are refused. Independent
// readers may verify the same original records without borrowing this lease.
func (policy *ActivationPolicy) HoldAppliedInstall(ctx context.Context, expected string) (*ActivationAppliedCustody, error) {
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	if policy == nil || policy.root != "/etc/syswarden/config" {
		return nil, errors.New("production applied-activation custody requires the fixed configuration root")
	}
	return policy.holdAppliedInstallAt(ctx, store, expected)
}

func (policy *ActivationPolicy) holdAppliedInstallAt(ctx context.Context, store activationApprovalStore, expected string) (_ *ActivationAppliedCustody, result error) {
	if !activationHex(expected) {
		return nil, errors.New("applied-activation custody requires the exact original approval")
	}
	owner := &ActivationAppliedCustody{policy: policy}
	defer func() {
		if result != nil {
			result = errors.Join(result, owner.Close())
		}
	}()
	var err error
	owner.policyLease, err = policy.lockActivationPolicy(ctx, store.uid, unix.LOCK_EX)
	if err != nil {
		return nil, err
	}
	owner.approval, err = policy.verifyApprovedAt(ctx, store)
	if err != nil {
		return nil, err
	}
	review := owner.approval.Review()
	if review.SHA256 != expected || review.Operation != "install" || !review.Applied {
		return nil, errors.New("native preservation requires the exact successfully applied install approval")
	}
	var directory activationDirectoryIdentity
	owner.root, directory, err = openActivationDirectory(store.path, store.uid)
	if err != nil {
		return nil, err
	}
	if directory != owner.approval.directory {
		return nil, errors.New("activation store changed before custody")
	}
	// Never use O_CREATE: a missing lock is incomplete historical evidence.
	// O_NONBLOCK lets metadata checks reject a substituted FIFO without waiting.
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
		return nil, errors.Join(errors.New("applied-activation custody requires the original private publication lock"), err)
	}
	if err := unix.Flock(int(owner.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.New("activation publication or retirement already holds custody")
	}
	owner.digest, err = activationAppliedWitnessDigest(owner.approval, owner.lock)
	if err != nil {
		return nil, err
	}
	if err := owner.Revalidate(ctx); err != nil {
		return nil, err
	}
	return owner, nil
}

func (owner *ActivationAppliedCustody) SHA256() string {
	if owner == nil || owner.closed {
		return ""
	}
	return owner.digest
}

func (owner *ActivationAppliedCustody) Revalidate(ctx context.Context) error {
	if owner == nil || owner.closed || owner.policy == nil || owner.approval == nil || owner.policyLease == nil || owner.root == nil || owner.file == nil || !activationHex(owner.digest) {
		return errors.New("applied-activation custody is unavailable")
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
		return errors.Join(errors.New("held activation publication lock changed"), err)
	}
	raw, current, err := readActivationFile(owner.root, activationLockName, owner.approval.store.uid, 0)
	if err != nil || len(raw) != 0 || current != owner.lock {
		return errors.Join(errors.New("activation publication lock was substituted"), err)
	}
	return errors.Join(owner.approval.Revalidate(ctx), owner.policy.Revalidate(ctx))
}

func (owner *ActivationAppliedCustody) Close() error {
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
