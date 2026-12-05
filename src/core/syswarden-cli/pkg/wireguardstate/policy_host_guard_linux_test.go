//go:build linux

package wireguardstate

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Every injected loss of host custody stops this file-only fixture. A later
// call obtains a new guard and inspects the retained state before continuing.
func TestPolicyHostGuardLossRetainsRecoverablePublication(t *testing.T) {
	for failAt := 1; failAt <= 70; failAt++ {
		root, uid, gid, policy, _ := openRCPolicyFenceFixture(t)
		lost := errors.New("native service custody lost")
		calls := 0
		guard := func() error {
			calls++
			if calls >= failAt {
				return lost
			}
			return nil
		}
		err := runGuardedPolicyFixture(root, uid, gid, policy, guard)
		if err == nil {
			if calls >= failAt {
				t.Fatal("guard loss was ignored", failAt, calls)
			}
			return
		}
		if !errors.Is(err, lost) {
			t.Fatal("unexpected fixture failure", failAt, err)
		}
		fence, err := InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil {
			t.Fatal(failAt, err)
		}
		policyState, err := InspectPolicyTransition(root, uid, gid)
		if err != nil {
			t.Fatal(failAt, err)
		}
		if err := runGuardedPolicyFixture(root, uid, gid, policy, guard); !errors.Is(err, lost) {
			t.Fatal("revoked guard was accepted", failAt, err)
		}
		againFence, err := InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		againPolicy, err := InspectPolicyTransition(root, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(fence, againFence) || !reflect.DeepEqual(policyState, againPolicy) {
			t.Fatal("refused guard changed evidence", failAt)
		}
		if err := runGuardedPolicyFixture(root, uid, gid, policy, func() error { return nil }); err != nil {
			t.Fatal("fresh guarded continuation failed", failAt, err)
		}
		if err := RefusePendingPolicyTransition(root); err != nil {
			t.Fatal("completed exact lineage remained blocked", failAt, err)
		}
	}
	t.Fatal("host guard boundary coverage did not converge")
}

func runGuardedPolicyFixture(root string, uid, gid uint32, policy OwnedPolicySnapshot, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	fence, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil {
		return err
	}
	if fence.State == "absent" {
		if err := BeginOpenRCPolicyFenceGuarded(root, policy, strings.Repeat("a", 64), uid, gid, guard); err != nil {
			return err
		}
		fence, err = InspectOpenRCPolicyFence(root, uid, gid)
		if err != nil {
			return err
		}
	}
	if !fence.Published && !fence.Retired && fence.State != "retaining" {
		if err := ContinueOpenRCPolicyFenceGuarded(root, fence, uid, gid, guard); err != nil {
			return err
		}
	}
	state, err := InspectPolicyTransition(root, uid, gid)
	if err != nil {
		return err
	}
	if state.State == "" {
		if err := BeginPolicyTransitionGuarded(root, policy, uid, gid, guard); err != nil {
			return err
		}
		state, err = InspectPolicyTransition(root, uid, gid)
		if err != nil {
			return err
		}
	}
	if !state.FilesCommitted && !state.Complete {
		if err := ContinuePolicyTransitionGuarded(root, state, uid, gid, guard); err != nil {
			return err
		}
		state, err = InspectPolicyTransition(root, uid, gid)
		if err != nil {
			return err
		}
	}
	fence, err = InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil {
		return err
	}
	if !fence.Retired {
		if err := RetireOpenRCPolicyFenceGuarded(root, fence, state, uid, gid, guard); err != nil {
			return err
		}
	}
	return FinalizePolicyTransitionGuarded(root, state, uid, gid, guard)
}

func TestPolicyPublicationRejectsMissingHostGuard(t *testing.T) {
	root, uid, gid, policy, _ := openRCPolicyFenceFixture(t)
	operations := []func() error{
		func() error { return BeginPolicyTransitionGuarded(root, policy, uid, gid, nil) },
		func() error { return ContinuePolicyTransitionGuarded(root, PolicyTransitionSnapshot{}, uid, gid, nil) },
		func() error { return FinalizePolicyTransitionGuarded(root, PolicyTransitionSnapshot{}, uid, gid, nil) },
		func() error {
			return BeginOpenRCPolicyFenceGuarded(root, policy, strings.Repeat("a", 64), uid, gid, nil)
		},
		func() error {
			return ContinueOpenRCPolicyFenceGuarded(root, OpenRCPolicyFenceSnapshot{}, uid, gid, nil)
		},
		func() error {
			return RetireOpenRCPolicyFenceGuarded(root, OpenRCPolicyFenceSnapshot{}, PolicyTransitionSnapshot{}, uid, gid, nil)
		},
	}
	for _, operation := range operations {
		if operation() == nil {
			t.Fatal("missing guard accepted")
		}
	}
	after, err := InspectOwnedPolicy(root, uid, gid)
	if err != nil || !reflect.DeepEqual(policy, after) {
		t.Fatal("unguarded call changed source", err)
	}
	fence, err := InspectOpenRCPolicyFence(root, uid, gid)
	if err != nil || fence.State != "absent" {
		t.Fatal("unguarded call published a fence", err)
	}
}
