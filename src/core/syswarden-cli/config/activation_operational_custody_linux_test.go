//go:build linux

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFeedRefreshCustodyRequiresOriginalApplicationRecord(t *testing.T) {
	policy, store, request := activationApprovalFixture(t)
	approval := approveActivationFixture(t, policy, store, request)
	hold := func() *ActivationUseCustody {
		t.Helper()
		owner, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = owner.Close() })
		return owner
	}

	pending := hold()
	before := intentFixtureFiles(t, store.path)
	if err := pending.VerifyApplied(t.Context()); err == nil {
		t.Fatal("scheduled refresh admitted a pending activation")
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
		t.Fatal("refresh changed the pending approval")
	}
	if err := pending.Close(); err != nil {
		t.Fatal(err)
	}
	if err := approval.MarkApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	applied := hold()
	if err := applied.VerifyApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(store.path, activationAppliedName), filepath.Join(t.TempDir(), "original-applied")); err != nil {
		t.Fatal(err)
	}
	if err := applied.VerifyApplied(t.Context()); err == nil {
		t.Fatal("scheduled refresh admitted a missing completion record")
	}
}

func TestOperationalApprovedUseExcludesNativeAppliedOwner(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	policy, store, _, approval := appliedCustodyFixture(t)
	before := intentFixtureFiles(t, store.path)
	consumer, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()
	if _, err := policy.useApprovedAt(t.Context(), store); err != nil {
		t.Fatal(err)
	}
	if owner, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest); err == nil {
		_ = owner.Close()
		t.Fatal("exclusive native owner bypassed live operational consumer")
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
		t.Fatal("existing approval consumption changed evidence")
	}
	if err := consumer.Close(); err != nil {
		t.Fatal(err)
	}
	owner, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal("completed command retained shared exclusion", err)
	}
	defer owner.Close()
	if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
		t.Fatal("custody transition changed existing approval records")
	}
}

func TestOperationalApprovedUseRejectsSubstitutedPublicationLock(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	policy, store, _, approval := appliedCustodyFixture(t)
	consumer, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()
	name := filepath.Join(store.path, activationLockName)
	if err := os.Rename(name, filepath.Join(t.TempDir(), "original-lock")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := consumer.Revalidate(t.Context()); err == nil {
		t.Fatal("same-byte publication lock replacement was adopted")
	}
	if owner, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest); err == nil {
		_ = owner.Close()
		t.Fatal("replacement approval lock bypassed original configuration lease")
	}
	if err := consumer.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(name)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("closure removed or replaced ambiguous lock evidence", err)
	}
}
