//go:build linux

package config

import (
	"context"
	"golang.org/x/sys/unix"
	"os"
	"reflect"
	"testing"
)

func TestAppliedCustodyExcludesAllPublicModuleWriters(t *testing.T) {
	for _, target := range append(append([]string(nil), ordinaryEditTargets...), "legacy-user-writer", "legacy-profile-writer") {
		t.Run(target, func(t *testing.T) {
			policy, store, _, approval := appliedCustodyFixture(t)
			owner, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			before := intentFixtureFiles(t, policy.root)
			var publish func() error
			switch target {
			case "legacy-user-writer":
				publish = func() error { return WriteValidatedUserModule(policy.root, []byte("# blocked concurrent edit\n")) }
			case "legacy-profile-writer":
				publish = func() error { return SetValidatedProfileName(policy.root, "Concurrent") }
			default:
				edit, err := BeginModuleEdit(t.Context(), policy.root, target)
				if err != nil {
					t.Fatal(err)
				}
				proposal, err := edit.Prepare(t.Context(), append(edit.Content(), []byte("\n# blocked concurrent edit\n")...))
				if err != nil {
					t.Fatal(err)
				}
				publish = func() error {
					return proposal.Publish(t.Context(), proposal.Review().ApprovalID, func() error { return nil })
				}
			}
			if err := publish(); err == nil {
				t.Error("configuration publication bypassed original native custody")
			}
			if !reflect.DeepEqual(before, intentFixtureFiles(t, policy.root)) {
				t.Error("refused publication changed original configuration")
			}
			if err := owner.Revalidate(t.Context()); err != nil {
				t.Error("native approval was invalidated by concurrent publisher", err)
			}
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			if err := SetValidatedProfileName(policy.root, "AfterClose"); err != nil {
				t.Fatal("publication stayed blocked after custody closed", err)
			}
		})
	}
}

func TestModuleRecoveryRequiresExclusiveConfigurationCustody(t *testing.T) {
	for _, phase := range []string{"prepared", "published_pending", "committed_cleanup", "rolled_back_cleanup"} {
		t.Run(phase, func(t *testing.T) {
			root, _, _ := recoveryFixture(t, phase, false)
			plan, err := PrepareModuleEditRecovery(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			// A retained original root descriptor models another cooperating operation.
			directory, err := os.OpenRoot(root)
			if err != nil {
				t.Fatal(err)
			}
			defer directory.Close()
			file, err := directory.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if err := lockEditTestReader(file); err != nil {
				t.Fatal(err)
			}
			before := intentFixtureFiles(t, root)
			if err := plan.Apply(t.Context(), plan.Review().ApprovalID, func() error { return nil }); err == nil {
				t.Error("file recovery bypassed held configuration reader")
			}
			if !reflect.DeepEqual(before, intentFixtureFiles(t, root)) {
				t.Error("blocked recovery changed retained evidence")
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			next, err := PrepareModuleEditRecovery(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if err := next.Apply(t.Context(), next.Review().ApprovalID, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func lockEditTestReader(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_SH|unix.LOCK_NB)
}
