//go:build linux

package config

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestActivationUseCustodyKeepsOriginalAuthorityAndNestedReaders(t *testing.T) {
	for _, applied := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending", true: "applied"}[applied], func(t *testing.T) {
			preserveOperatorPolicyGlobals(t)
			policy, store, request := activationApprovalFixture(t)
			approval := approveActivationFixture(t, policy, store, request)
			if applied {
				if err := approval.MarkApplied(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			before := intentFixtureFiles(t, store.path)
			first, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			nested, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
			if err != nil {
				t.Fatal("nested reload custody failed", err)
			}
			defer nested.Close()
			if err := first.Revalidate(t.Context()); err != nil {
				t.Fatal(err)
			}
			request.PreviousApprovalSHA256 = approval.digest
			request.PlanSHA256 = strings.Repeat("b", 64)
			request.ApprovedPlanSHA256 = request.PlanSHA256
			if _, err := policy.approveAt(t.Context(), store, request, func() error { t.Fatal("competing approval reached host observation"); return nil }); err == nil {
				t.Fatal("competing approval accepted")
			}
			if err := SetValidatedProfileName(policy.root, "Concurrent"); err == nil {
				t.Fatal("concurrent TOML publication accepted")
			}
			if removal, err := inspectActivationStateRemovalAt(store); err == nil {
				if removal != nil {
					_ = removal.Close()
				}
				t.Fatal("retirement bypassed active readers")
			}
			if _, err := policy.useApprovedAt(t.Context(), store); err != nil {
				t.Fatal("independent exact policy reader refused", err)
			}
			if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
				t.Fatal("custody changed approval evidence")
			}
			if applied {
				if err := first.MarkApplied(t.Context()); err != nil {
					t.Fatal("already completed evidence required exclusive publication", err)
				}
			}
			if err := nested.Close(); err != nil {
				t.Fatal(err)
			}
			if err := first.MarkApplied(t.Context()); err != nil {
				t.Fatal("completion after nested reload failed", err)
			}
			completed, err := policy.verifyApprovedAt(t.Context(), store)
			if err != nil || !completed.Review().Applied {
				t.Fatal("missing applied evidence", err)
			}
			after := intentFixtureFiles(t, store.path)
			if err := first.MarkApplied(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(after, intentFixtureFiles(t, store.path)) {
				t.Fatal("repeated completion rewrote evidence")
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			if first.Revalidate(t.Context()) == nil || first.MarkApplied(t.Context()) == nil {
				t.Fatal("closed authority remained usable")
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := policy.approveAt(t.Context(), store, request, func() error { return nil }); err != nil {
				t.Fatal("closed command retained publication lease", err)
			}
		})
	}
}

func TestActivationUseCustodyFailedConversionCannotClaimCompletion(t *testing.T) {
	policy, store, request := activationApprovalFixture(t)
	approval := approveActivationFixture(t, policy, store, request)
	first, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	before := intentFixtureFiles(t, store.path)
	if err := first.MarkApplied(t.Context()); err == nil {
		t.Fatal("completion accepted while another command retained shared custody")
	}
	if !reflect.DeepEqual(before, intentFixtureFiles(t, store.path)) {
		t.Fatal("failed lock conversion wrote completion")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if first.Revalidate(t.Context()) == nil || first.MarkApplied(t.Context()) == nil {
		t.Fatal("failed conversion authority was reused")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if err := fresh.MarkApplied(t.Context()); err != nil {
		t.Fatal("fresh custody was not released", err)
	}
}

func TestActivationUseCustodyRejectsMissingUnsafeOrChangedAuthorityWithoutRepair(t *testing.T) {
	for _, kind := range []string{"absent", "wrong-digest", "cancelled", "missing-lock", "symlink-lock", "fifo-lock", "hardlink-lock", "unsafe-mode", "store-busy", "policy-busy"} {
		t.Run(kind, func(t *testing.T) {
			policy, store, request := activationApprovalFixture(t)
			expected := strings.Repeat("a", 64)
			ctx := t.Context()
			if kind != "absent" {
				approval := approveActivationFixture(t, policy, store, request)
				expected = approval.digest
				path := filepath.Join(store.path, activationLockName)
				switch kind {
				case "wrong-digest":
					expected = strings.Repeat("f", 64)
				case "cancelled":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				case "missing-lock", "symlink-lock", "fifo-lock":
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if kind == "symlink-lock" {
						if err := os.Symlink("approved.json", path); err != nil {
							t.Fatal(err)
						}
					}
					if kind == "fifo-lock" {
						if err := unix.Mkfifo(path, 0600); err != nil {
							t.Fatal(err)
						}
					}
				case "hardlink-lock":
					if err := os.Link(path, filepath.Join(t.TempDir(), "other")); err != nil {
						t.Fatal(err)
					}
				case "unsafe-mode":
					if err := os.Chmod(path, 0644); err != nil {
						t.Fatal(err)
					} // #nosec G302 -- deliberate invalid lock mode in a private negative test
				case "store-busy":
					unlock, err := lockActivationStore(store)
					if err != nil {
						t.Fatal(err)
					}
					defer unlock()
				case "policy-busy":
					lease, err := policy.lockActivationPolicy(ctx, store.uid, unix.LOCK_EX)
					if err != nil {
						t.Fatal(err)
					}
					defer lease.Close()
				}
			}
			if owner, err := policy.holdApprovedUseAt(ctx, store, expected); err == nil {
				_ = owner.Close()
				t.Fatal("invalid authority accepted")
			}
			if kind == "absent" {
				if _, err := os.Lstat(store.path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("capture created missing approval", err)
				}
			}
			if kind == "missing-lock" {
				if _, err := os.Lstat(filepath.Join(store.path, activationLockName)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("capture repaired absent lock", err)
				}
			}
			if kind != "policy-busy" {
				lease, err := policy.lockActivationPolicy(t.Context(), store.uid, unix.LOCK_EX)
				if err != nil {
					t.Fatal("failed capture leaked configuration custody", err)
				}
				if err := lease.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestActivationUseCustodyDetectsPrivilegedEvidenceReplacement(t *testing.T) {
	for _, kind := range []string{"lock", "approval", "application", "config", "root", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			policy, store, _, approval := appliedCustodyFixture(t)
			owner, err := policy.holdApprovedUseAt(t.Context(), store, approval.digest)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			ctx := t.Context()
			switch kind {
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "root":
				if err := os.Rename(policy.root, policy.root+"-original"); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.Rename(policy.root+"-original", policy.root); err != nil {
						t.Error(err)
					}
				}()
			default:
				path := store.path
				name := map[string]string{"lock": activationLockName, "approval": activationApprovedName, "application": activationAppliedName}[kind]
				if kind == "config" {
					path = policy.root
					name = "modules/99-user.toml"
				}
				directory, err := os.OpenRoot(path)
				if err != nil {
					t.Fatal(err)
				}
				defer directory.Close()
				old, err := directory.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				defer old.Close()
				raw, err := directory.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := directory.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := directory.WriteFile(name, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if owner.Revalidate(ctx) == nil || owner.MarkApplied(ctx) == nil {
				t.Fatal("changed original authority accepted")
			}
		})
	}
}
