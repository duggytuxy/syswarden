//go:build linux

package config

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestAppliedObservationMatchesCustodyWhileExclusiveLeaseIsHeld(t *testing.T) {
	policy, store, _, approval := appliedCustodyFixture(t)
	before := intentFixtureFiles(t, store.path)
	owner, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	observation, err := policy.observeAppliedInstallAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal("independent read attempted a conflicting lock", err)
	}
	if observation.SHA256() != owner.SHA256() || observation.Revalidate(t.Context()) != nil {
		t.Fatal("observation does not bind the same exact applied evidence")
	}
	if err := observation.Close(); err != nil {
		t.Fatal(err)
	}
	if observation.SHA256() != "" || observation.Revalidate(t.Context()) == nil {
		t.Fatal("closed observation survived")
	}
	if err := observation.Close(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
		t.Fatal("read-only observation changed evidence")
	}
	if _, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest); err == nil {
		t.Fatal("observation released another owner's exclusive custody")
	}
}

func TestAppliedObservationRefusesIncompleteEvidenceWithoutRepair(t *testing.T) {
	for _, kind := range []string{"absent", "pending", "reload", "wrong-digest", "missing-lock", "cancelled", "nil-context"} {
		t.Run(kind, func(t *testing.T) {
			policy, store, request := activationApprovalFixture(t)
			expected := strings.Repeat("a", 64)
			ctx := t.Context()
			if kind != "absent" {
				if kind == "reload" {
					request.Operation = "reload"
				}
				approval := approveActivationFixture(t, policy, store, request)
				expected = approval.digest
				if kind != "pending" {
					if err := approval.MarkApplied(ctx); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "missing-lock" {
					root, err := os.OpenRoot(store.path)
					if err != nil {
						t.Fatal(err)
					}
					err = root.Remove(activationLockName)
					_ = root.Close()
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			if kind == "wrong-digest" {
				expected = strings.Repeat("f", 64)
			}
			if kind == "cancelled" {
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			if kind == "nil-context" {
				ctx = nil
			}
			var before map[string]string
			if kind != "absent" {
				before = intentFixtureFiles(t, store.path)
			}
			if observed, err := policy.observeAppliedInstallAt(ctx, store, expected); err == nil {
				_ = observed.Close()
				t.Fatal("incomplete authority accepted")
			}
			if kind == "absent" {
				if _, err := os.Lstat(store.path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("observation created store", err)
				}
			} else if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
				t.Fatal("observation repaired evidence")
			}
		})
	}
}

func TestAppliedObservationRejectsIdenticalByteReplacement(t *testing.T) {
	for _, name := range []string{activationLockName, activationApprovedName, activationAppliedName} {
		t.Run(name, func(t *testing.T) {
			policy, store, _, approval := appliedCustodyFixture(t)
			observed, err := policy.observeAppliedInstallAt(t.Context(), store, approval.digest)
			if err != nil {
				t.Fatal(err)
			}
			defer observed.Close()
			root, err := os.OpenRoot(store.path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			raw, err := root.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := root.Rename(name, name+".original"); err != nil {
				t.Fatal(err)
			}
			if err := root.WriteFile(name, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := observed.Revalidate(t.Context()); err == nil {
				t.Fatal("original identities were recaptured")
			}
		})
	}
}
