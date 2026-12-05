//go:build linux

package config

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// ActivationAppliedObservation retains exact existing approval, completion and
// publication-lock identities. It takes no locks, creates no files and grants
// no mutation authority. An exclusive native owner may inspect it independently.
type ActivationAppliedObservation struct {
	policy   *ActivationPolicy
	approval *ActivationApproval
	root     *os.Root
	file     *os.File
	lock     activationFileIdentity
	digest   string
	closed   bool
}

func (policy *ActivationPolicy) ObserveAppliedInstall(ctx context.Context, expected string) (*ActivationAppliedObservation, error) {
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	if policy == nil || policy.root != "/etc/syswarden/config" {
		return nil, errors.New("production applied-activation observation requires the fixed configuration root")
	}
	return policy.observeAppliedInstallAt(ctx, store, expected)
}

func (policy *ActivationPolicy) observeAppliedInstallAt(ctx context.Context, store activationApprovalStore, expected string) (_ *ActivationAppliedObservation, result error) {
	if err := activationPolicyContext(ctx); err != nil {
		return nil, err
	}
	if policy == nil || !activationHex(expected) {
		return nil, errors.New("applied-activation observation requires an exact original approval")
	}
	owner := &ActivationAppliedObservation{policy: policy}
	defer func() {
		if result != nil {
			result = errors.Join(result, owner.Close())
		}
	}()
	var err error
	owner.approval, err = policy.verifyApprovedAt(ctx, store)
	if err != nil {
		return nil, err
	}
	review := owner.approval.Review()
	if owner.approval == nil || review.SHA256 != expected || review.Operation != "install" || !review.Applied {
		return nil, errors.New("applied-activation observation requires the original successful install approval")
	}
	var directory activationDirectoryIdentity
	owner.root, directory, err = openActivationDirectory(store.path, store.uid)
	if err != nil {
		return nil, err
	}
	if directory != owner.approval.directory {
		return nil, errors.New("activation store changed before observation")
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
		return nil, errors.Join(errors.New("applied-activation observation requires the original private publication lock"), err)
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

func activationAppliedWitnessDigest(approval *ActivationApproval, lock activationFileIdentity) (string, error) {
	if approval == nil || !approval.Review().Applied {
		return "", errors.New("applied-activation witness is incomplete")
	}
	review := approval.Review()
	wire, err := activationCanonical(activationAppliedCustodyWitness{
		Schema: "syswarden-applied-activation-custody-v1", ApprovalSHA256: review.SHA256,
		PolicySHA256: review.PolicySHA256, HostSHA256: review.HostSHA256,
		Directory: approval.directory, Approval: approval.identity, Applied: approval.appliedIdentity, Lock: lock,
	})
	if err != nil {
		return "", err
	}
	return activationDigest(wire), nil
}

func (owner *ActivationAppliedObservation) SHA256() string {
	if owner == nil || owner.closed {
		return ""
	}
	return owner.digest
}

func (owner *ActivationAppliedObservation) Revalidate(ctx context.Context) error {
	if err := activationPolicyContext(ctx); err != nil {
		return err
	}
	if owner == nil || owner.closed || owner.policy == nil || owner.approval == nil || owner.root == nil || owner.file == nil || !activationHex(owner.digest) {
		return errors.New("applied-activation observation is unavailable")
	}
	if err := errors.Join(owner.policy.Revalidate(ctx), owner.approval.Revalidate(ctx)); err != nil {
		return err
	}
	info, err := owner.file.Stat()
	if err != nil {
		return err
	}
	held, err := activationFileFrom(info, nil, owner.approval.store.uid, 0)
	if err != nil || held != owner.lock {
		return errors.Join(errors.New("observed activation publication lock changed"), err)
	}
	raw, current, err := readActivationFile(owner.root, activationLockName, owner.approval.store.uid, 0)
	if err != nil || len(raw) != 0 || current != owner.lock {
		return errors.Join(errors.New("observed activation publication lock was substituted"), err)
	}
	return errors.Join(owner.approval.Revalidate(ctx), owner.policy.Revalidate(ctx))
}

func (owner *ActivationAppliedObservation) Close() error {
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
	return err
}
