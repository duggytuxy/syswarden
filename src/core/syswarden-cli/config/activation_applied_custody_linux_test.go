//go:build linux

package config

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func appliedCustodyFixture(t *testing.T) (*ActivationPolicy, activationApprovalStore, ActivationApprovalRequest, *ActivationApproval) {
	t.Helper()
	policy, store, request := activationApprovalFixture(t)
	pending := approveActivationFixture(t, policy, store, request)
	if err := pending.MarkApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	approval, err := policy.verifyApprovedAt(t.Context(), store)
	if err != nil || !approval.Review().Applied {
		t.Fatal(err)
	}
	return policy, store, request, approval
}

func TestAppliedActivationCustodyExcludesPublicationAndRetirement(t *testing.T) {
	preserveOperatorPolicyGlobals(t)
	policy, store, request, approval := appliedCustodyFixture(t)
	before := intentFixtureFiles(t, store.path)
	owner, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if !activationHex(owner.SHA256()) {
		t.Fatal("missing exact custody digest")
	}
	if _, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest); err == nil {
		t.Fatal("second exclusive owner accepted")
	}
	request.PreviousApprovalSHA256 = approval.digest
	request.PlanSHA256, request.ApprovedPlanSHA256 = strings.Repeat("b", 64), strings.Repeat("b", 64)
	if _, err := policy.approveAt(t.Context(), store, request, func() error { return nil }); err == nil {
		t.Fatal("publication bypassed custody")
	}
	if removal, err := inspectActivationStateRemovalAt(store); err == nil {
		if removal != nil {
			_ = removal.Close()
		}
		t.Fatal("removal bypassed custody")
	}
	if _, err := policy.verifyApprovedAt(t.Context(), store); err != nil {
		t.Fatal("independent read blocked", err)
	}
	if _, err := policy.useApprovedAt(t.Context(), store); err != nil {
		t.Fatal("exact existing consumption blocked", err)
	}
	if err := approval.MarkApplied(t.Context()); err != nil {
		t.Fatal("read-only repeated completion blocked", err)
	}
	if err := owner.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
		t.Fatal("custody mutated records")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if owner.SHA256() != "" || owner.Revalidate(t.Context()) == nil {
		t.Fatal("closed custody stayed usable")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.approveAt(t.Context(), store, request, func() error { return nil }); err != nil {
		t.Fatal("custody was not released", err)
	}
}

func TestAppliedActivationCustodyRejectsIncompleteAuthorityWithoutRepair(t *testing.T) {
	for _, kind := range []string{"absent", "pending", "reload", "wrong-digest", "missing-lock", "cancelled"} {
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
				if kind == "wrong-digest" {
					expected = strings.Repeat("f", 64)
				}
				if kind == "cancelled" {
					c, cancel := context.WithCancel(ctx)
					cancel()
					ctx = c
				}
			}
			var before map[string]string
			if kind != "absent" {
				before = intentFixtureFiles(t, store.path)
			}
			if owner, err := policy.holdAppliedInstallAt(ctx, store, expected); err == nil {
				_ = owner.Close()
				t.Fatal("incomplete authority accepted")
			}
			if kind == "absent" {
				if _, err := os.Lstat(store.path); !os.IsNotExist(err) {
					t.Fatal("refusal created records", err)
				}
			} else if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
				t.Fatal("refusal changed records")
			}
			lease, err := policy.lockActivationPolicy(t.Context(), store.uid, unix.LOCK_EX)
			if err != nil {
				t.Fatal("failed capture leaked policy custody", err)
			}
			if err := lease.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAppliedActivationCustodyDetectsOriginalEvidenceDrift(t *testing.T) {
	for _, kind := range []string{"lock", "application", "approval", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			policy, store, _, approval := appliedCustodyFixture(t)
			owner, err := policy.holdAppliedInstallAt(t.Context(), store, approval.digest)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			ctx := t.Context()
			if kind == "cancelled" {
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			} else {
				name := map[string]string{"lock": activationLockName, "application": activationAppliedName, "approval": activationApprovedName}[kind]
				root, err := os.OpenRoot(store.path)
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				original, err := root.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				defer original.Close()
				raw, err := root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := root.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile(name, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := owner.Revalidate(ctx); err == nil {
				t.Fatal("original evidence drift accepted")
			}
		})
	}
}
