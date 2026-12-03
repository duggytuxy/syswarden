//go:build linux

package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ActivationAbsence retains publication exclusion for an exact unapproved
// policy. It proves neither runtime inactivity nor permission to update a
// package. A native coordinator must establish those independently, retain this
// custody through its outcome checks and preserve its own crash recovery gate.
// This single-owner handle must not be used concurrently with Close.
type ActivationAbsence struct {
	observation *ActivationAbsenceObservation
	lease       *activationPolicyLease
	failed      bool
	// A keeper borrow observes under its original publication owner. It never
	// owns or closes that owner's actual lease.
	borrowed       *RemovalPublication
	borrowedClosed bool
}

// ActivationAbsenceObservation independently reads the exact absent state. It
// does not acquire publication exclusion or establish a native transaction's
// authority. Its caller must compare its digest with the original approved
// observation and separately retain the publication lease and recovery gate.
// This single-owner handle must not be used concurrently with Close.
type ActivationAbsenceObservation struct {
	policy  *ActivationPolicy
	store   activationApprovalStore
	anchor  *os.Root
	witness activationAbsenceWitness
	digest  string
	closed  bool
}

type activationAbsenceWitness struct {
	Schema       string                      `json:"schema"`
	PolicySHA256 string                      `json:"policy_sha256"`
	HostSHA256   string                      `json:"host_sha256"`
	StorePath    string                      `json:"store_path"`
	AnchorPath   string                      `json:"anchor_path"`
	Anchor       activationDirectoryIdentity `json:"anchor"`
}

type activationPolicyLease struct {
	root *os.Root
	file *os.File
}

// HoldActivationAbsent reads without creating activation state or changing
// configuration. Only an absent activation directory is supported; even an
// empty existing directory is unresolved history, not a fresh-state receipt.
// Approval publication uses the same existing configuration-directory inode.
// No new approval can be published by that ingress until Close releases it.
func (policy *ActivationPolicy) HoldActivationAbsent(ctx context.Context) (*ActivationAbsence, error) {
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	if policy == nil || policy.root != "/etc/syswarden/config" {
		return nil, errors.New("production activation absence requires the fixed configuration root")
	}
	return policy.holdActivationAbsentAt(ctx, store)
}

// HoldActivationAbsentRetainingFailure has the same fixed-root admission as
// HoldActivationAbsent, but transfers a concrete owner even on error after an
// exclusive kernel lease was acquired. Every non-nil return must be retained
// through the caller's abort/reaping boundary and explicitly closed, including
// when err is non-nil. A failed owner has no absence digest and cannot revalidate.
// Pre-acquisition failures return nil. This adds no native transaction authority.
func (policy *ActivationPolicy) HoldActivationAbsentRetainingFailure(ctx context.Context) (*ActivationAbsence, error) {
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	if policy == nil || policy.root != "/etc/syswarden/config" {
		return nil, errors.New("production activation absence requires the fixed configuration root")
	}
	return policy.holdActivationAbsentRetainingFailureAt(ctx, store)
}

// ObserveActivationAbsent permits an independent terminal verifier to read the
// same witness while the original coordinator holds publication exclusion. It
// never tries to acquire a second exclusive lease, writes state or substitutes
// a current observation for the transaction's original approved digest.
func (policy *ActivationPolicy) ObserveActivationAbsent(ctx context.Context) (*ActivationAbsenceObservation, error) {
	store, err := productionActivationStore()
	if err != nil {
		return nil, err
	}
	if policy == nil || policy.root != "/etc/syswarden/config" {
		return nil, errors.New("production activation absence requires the fixed configuration root")
	}
	return policy.observeActivationAbsentAt(ctx, store)
}

func (policy *ActivationPolicy) holdActivationAbsentAt(ctx context.Context, store activationApprovalStore) (*ActivationAbsence, error) {
	owner, err := policy.holdActivationAbsentRetainingFailureAt(ctx, store)
	if err != nil {
		return nil, errors.Join(err, owner.Close())
	}
	return owner, nil
}

func (policy *ActivationPolicy) holdActivationAbsentRetainingFailureAt(ctx context.Context, store activationApprovalStore) (*ActivationAbsence, error) {
	lease, err := policy.lockActivationPolicyRetainingFailure(ctx, store.uid, unix.LOCK_EX)
	if lease == nil {
		return nil, err
	}
	owner := &ActivationAbsence{lease: lease, failed: true}
	if err != nil {
		return owner, err
	}
	owner.observation, err = policy.observeActivationAbsentAt(ctx, store)
	if err != nil {
		return owner, err
	}
	owner.failed = false
	return owner, nil
}

func (policy *ActivationPolicy) observeActivationAbsentAt(ctx context.Context, store activationApprovalStore) (_ *ActivationAbsenceObservation, result error) {
	if err := policy.Revalidate(ctx); err != nil {
		return nil, err
	}
	absence := &ActivationAbsenceObservation{policy: policy, store: store}
	defer func() {
		if result != nil {
			result = errors.Join(result, absence.Close())
		}
	}()
	anchor, path, identity, err := observeAbsentActivationStore(store)
	if err != nil {
		return nil, err
	}
	absence.anchor = anchor
	host, err := policy.HostSHA256()
	if err != nil {
		return nil, err
	}
	absence.witness = activationAbsenceWitness{
		Schema: "syswarden-activation-absence-v1", PolicySHA256: policy.Review().Digest,
		HostSHA256: host, StorePath: store.path, AnchorPath: path, Anchor: identity,
	}
	raw, err := activationCanonical(absence.witness)
	if err != nil {
		return nil, err
	}
	absence.digest = activationDigest(raw)
	if err := absence.Revalidate(ctx); err != nil {
		return nil, err
	}
	return absence, nil
}

func (absence *ActivationAbsence) SHA256() string {
	if absence != nil && absence.borrowed != nil {
		if absence.failed || absence.borrowedClosed || !absence.originalBorrow() || absence.borrowed.closed || absence.borrowed.failed {
			return ""
		}
		return absence.observation.SHA256()
	}
	if absence == nil || absence.failed || absence.lease == nil {
		return ""
	}
	return absence.observation.SHA256()
}

func (absence *ActivationAbsence) Revalidate(ctx context.Context) (result error) {
	if absence != nil && absence.borrowed != nil {
		if absence.failed || absence.borrowedClosed || !absence.originalBorrow() {
			return errors.New("activation absence lost its original publication borrow")
		}
		defer func() {
			if result != nil {
				absence.failed = true
			}
		}()
		if err := absence.borrowed.Revalidate(ctx); err != nil {
			return err
		}
		if err := absence.observation.Revalidate(ctx); err != nil {
			return err
		}
		return absence.borrowed.Revalidate(ctx)
	}
	if absence == nil || absence.failed || absence.lease == nil || absence.lease.file == nil || absence.lease.root == nil {
		return errors.New("activation absence custody is unavailable")
	}
	return absence.observation.Revalidate(ctx)
}

// Close releases this handle's observation and, for a directly acquired owner,
// its exclusive publication lease. A borrowed observation never closes or
// unlocks the original keeper's publication lease.
func (absence *ActivationAbsence) Close() error {
	if absence == nil {
		return nil
	}
	if absence.borrowed != nil {
		if !absence.originalBorrow() {
			return errors.New("copied activation absence cannot close an original borrow")
		}
		if absence.borrowedClosed {
			return nil
		}
		absence.borrowedClosed = true
		return absence.observation.Close()
	}
	err := errors.Join(absence.observation.Close(), absence.lease.Close())
	absence.lease = nil
	return err
}

// SHA256 binds exact TOML, its source scope, the absent state path and the
// nearest protected existing ancestor. It is an observation, never consent.
func (absence *ActivationAbsenceObservation) SHA256() string {
	if absence == nil || absence.closed {
		return ""
	}
	return absence.digest
}

func (absence *ActivationAbsenceObservation) Revalidate(ctx context.Context) error {
	if absence == nil || absence.closed || absence.anchor == nil || absence.digest == "" {
		return errors.New("activation absence custody is unavailable")
	}
	if err := absence.policy.Revalidate(ctx); err != nil {
		return err
	}
	root, path, identity, err := observeAbsentActivationStore(absence.store)
	if err != nil {
		return err
	}
	if err := root.Close(); err != nil {
		return err
	}
	if path != absence.witness.AnchorPath || identity != absence.witness.Anchor {
		return errors.New("activation absence ancestor changed after capture")
	}
	return absence.policy.Revalidate(ctx)
}

// Close releases descriptors only. It never removes files or claims native
// completion. The original anchor stays open until then to prevent inode reuse.
func (absence *ActivationAbsenceObservation) Close() error {
	if absence == nil || absence.closed {
		return nil
	}
	absence.closed = true
	var err error
	if absence.anchor != nil {
		err = absence.anchor.Close()
	}
	return err
}

func observeAbsentActivationStore(store activationApprovalStore) (*os.Root, string, activationDirectoryIdentity, error) {
	empty := activationDirectoryIdentity{}
	if !filepath.IsAbs(store.path) || filepath.Clean(store.path) != store.path || store.path == "/" {
		return nil, "", empty, errors.New("activation absence path is not canonical")
	}
	if err := refuseActivationRetirement(store.path, store.uid); err != nil {
		return nil, "", empty, err
	}
	root, _, err := openActivationDirectory(store.path, store.uid)
	if err == nil {
		return nil, "", empty, errors.Join(errors.New("activation state already exists; inactive authority cannot be inferred"), root.Close())
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", empty, err
	}
	for path := filepath.Dir(store.path); ; path = filepath.Dir(path) {
		root, identity, err := openActivationDirectory(path, store.uid)
		if err == nil {
			return root, path, identity, nil
		}
		if !errors.Is(err, os.ErrNotExist) || path == "/" {
			return nil, "", empty, err
		}
	}
}

func (policy *ActivationPolicy) lockActivationPolicy(ctx context.Context, uid uint32, mode int) (*activationPolicyLease, error) {
	lease, err := policy.lockActivationPolicyRetainingFailure(ctx, uid, mode)
	if err != nil {
		return nil, errors.Join(err, lease.Close())
	}
	return lease, nil
}

// A non-nil error return still owns an acquired kernel lease. Only callers
// explicitly preserving that lifetime may use this helper directly.
func (policy *ActivationPolicy) lockActivationPolicyRetainingFailure(ctx context.Context, uid uint32, mode int) (*activationPolicyLease, error) {
	if mode != unix.LOCK_SH && mode != unix.LOCK_EX {
		return nil, errors.New("activation publication lease mode is unsupported")
	}
	if err := policy.Revalidate(ctx); err != nil {
		return nil, err
	}
	lease, err := lockConfigurationDirectoryRetainingFailure(policy.root, uid, policy.snapshot.configRootInfo, mode)
	if err != nil {
		return lease, err
	}
	if err := policy.Revalidate(ctx); err != nil {
		return lease, err
	}
	return lease, nil
}

// All cooperating TOML writers use exclusive custody of this existing inode.
// This is not protection against arbitrary privileged writes; callers retain
// exact snapshot checks and must refuse source or directory replacement.
func lockConfigurationDirectory(path string, uid uint32, expected os.FileInfo, mode int) (*activationPolicyLease, error) {
	lease, err := lockConfigurationDirectoryRetainingFailure(path, uid, expected, mode)
	if err != nil {
		return nil, errors.Join(err, lease.Close())
	}
	return lease, nil
}

// Before flock succeeds, failures close all opened descriptors. After success,
// even an inode mismatch returns the retained actual lease to its caller.
func lockConfigurationDirectoryRetainingFailure(path string, uid uint32, expected os.FileInfo, mode int) (_ *activationPolicyLease, result error) {
	if expected == nil || (mode != unix.LOCK_SH && mode != unix.LOCK_EX) {
		return nil, errors.New("configuration custody requires an original directory and supported mode")
	}
	root, _, err := openActivationDirectory(path, uid)
	if err != nil {
		return nil, err
	}
	lease := &activationPolicyLease{root: root}
	acquired := false
	defer func() {
		if result != nil && !acquired {
			result = errors.Join(result, lease.Close())
		}
	}()
	file, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	lease.file = file
	if err := unix.Flock(int(file.Fd()), mode|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("activation publication or native-preservation custody is already held: %w", err)
	}
	acquired = true
	// Revalidate after acquiring the retained inode, before any approval write.
	// A replacement configuration root must not split the lock namespace.
	info, err := file.Stat()
	if err != nil || !os.SameFile(info, expected) {
		return lease, errors.New("activation policy directory changed while acquiring custody")
	}
	return lease, nil
}

func (lease *activationPolicyLease) Close() error {
	if lease == nil {
		return nil
	}
	var err error
	if lease.file != nil {
		err = lease.file.Close()
		lease.file = nil
	}
	if lease.root != nil {
		err = errors.Join(err, lease.root.Close())
		lease.root = nil
	}
	return err
}
