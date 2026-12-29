//go:build linux

package wireguardstate

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestSystemdPolicyCompletionReconfirmsEachUncertainSynchronization(t *testing.T) {
	original := syncPolicyDurabilityFile
	t.Cleanup(func() { syncPolicyDurabilityFile = original })
	for _, after := range []bool{false, true} {
		for failAt := 1; failAt <= 10; failAt++ {
			root, uid, gid, source, _ := systemdPolicyFenceFixture(t)
			guard := func() error { return nil }
			if err := runGuardedSystemdPolicyFixture(root, uid, gid, source, guard); err != nil {
				t.Fatal(err)
			}
			before, err := InspectPolicyTransition(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			fenceBefore, err := InspectSystemdPolicyFence(root, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			uncertain := errors.New("injected completed synchronization uncertainty")
			syncPolicyDurabilityFile = func(file *os.File) error {
				calls++
				if calls == failAt && !after {
					return uncertain
				}
				err := original(file)
				if calls == failAt && after {
					return errors.Join(err, uncertain)
				}
				return err
			}
			if err := ConfirmInactiveSystemdPolicyCompletion(root, uid, gid, guard); !errors.Is(err, uncertain) {
				t.Fatal("sync failure was hidden", failAt, after, err)
			}
			syncPolicyDurabilityFile = original
			current, err := InspectPolicyTransition(root, uid, gid)
			if err != nil || !reflect.DeepEqual(before, current) {
				t.Fatal("uncertain synchronization changed completed files", err)
			}
			fence, err := InspectSystemdPolicyFence(root, uid, gid)
			if err != nil || !reflect.DeepEqual(fenceBefore, fence) {
				t.Fatal("uncertain synchronization changed retained fence", err)
			}
			if err := ConfirmInactiveSystemdPolicyCompletion(root, uid, gid, guard); err != nil {
				t.Fatal("exact repeated synchronization failed", err)
			}
		}
	}
}

func TestSystemdPolicyCompletionRequiresLiveGuardAndUnchangedLineage(t *testing.T) {
	for _, kind := range []string{"missing-guard", "lost-guard", "changed-lineage"} {
		t.Run(kind, func(t *testing.T) {
			root, uid, gid, source, files := systemdPolicyFenceFixture(t)
			if err := runGuardedSystemdPolicyFixture(root, uid, gid, source, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			guard := func() error { return nil }
			switch kind {
			case "missing-guard":
				guard = nil
			case "lost-guard":
				guard = func() error { return errors.New("native lease lost") }
			case "changed-lineage":
				if err := files.Chmod("etc/systemd/system/.syswarden-wg-policy-fence-v1.retained", 0644); err != nil { // #nosec G302 -- [0644] Expose retained systemd fence evidence to test refusal of changed policy lineage.
					t.Fatal(err)
				}
			}
			if err := ConfirmInactiveSystemdPolicyCompletion(root, uid, gid, guard); err == nil {
				t.Fatal("invalid completion custody accepted")
			}
		})
	}
}

func runGuardedSystemdPolicyFixture(root string, uid, gid uint32, policy OwnedPolicySnapshot, guard func() error) error {
	if err := guard(); err != nil {
		return err
	}
	fence, err := InspectSystemdPolicyFence(root, uid, gid)
	if err != nil {
		return err
	}
	if fence.State == "absent" {
		if err := BeginSystemdPolicyFenceGuarded(root, policy, strings.Repeat("a", 64), uid, gid, guard); err != nil {
			return err
		}
		fence, err = InspectSystemdPolicyFence(root, uid, gid)
		if err != nil {
			return err
		}
	}
	if !fence.Published && !fence.Retired && fence.State != "retaining" {
		if err := ContinueSystemdPolicyFenceGuarded(root, fence, uid, gid, guard); err != nil {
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
	fence, err = InspectSystemdPolicyFence(root, uid, gid)
	if err != nil {
		return err
	}
	if !fence.Retired {
		if err := RetireSystemdPolicyFenceGuarded(root, fence, state, uid, gid, guard); err != nil {
			return err
		}
	}
	return FinalizePolicyTransitionGuarded(root, state, uid, gid, guard)
}
