//go:build linux

package config

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestCapturedAppliedApprovalCannotLoseOrReplaceApplicationEvidence(t *testing.T) {
	for _, change := range []string{"removed", "same-bytes-replaced", "same-bytes-rewritten"} {
		t.Run(change, func(t *testing.T) {
			policy, store, request := activationApprovalFixture(t)
			pending := approveActivationFixture(t, policy, store, request)
			if err := pending.MarkApplied(t.Context()); err != nil {
				t.Fatal(err)
			}
			approval, err := policy.verifyApprovedAt(t.Context(), store)
			if err != nil || !approval.Review().Applied {
				t.Fatal("missing original application evidence", err)
			}
			root, err := os.OpenRoot(store.path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			raw, err := root.ReadFile(activationAppliedName)
			if err != nil {
				t.Fatal(err)
			}
			original, err := root.Open(activationAppliedName)
			if err != nil {
				t.Fatal(err)
			}
			defer original.Close() // Retaining the original inode excludes accidental inode reuse.
			switch change {
			case "removed":
				err = root.Remove(activationAppliedName)
			case "same-bytes-replaced":
				if err = root.Remove(activationAppliedName); err == nil {
					err = root.WriteFile(activationAppliedName, raw, 0600)
				}
			case "same-bytes-rewritten":
				err = root.WriteFile(activationAppliedName, raw, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := approval.Revalidate(t.Context()); err == nil {
				t.Error("captured applied approval survived changed application evidence")
			}
			if err := approval.MarkApplied(t.Context()); err == nil {
				t.Error("old applied authority repaired or accepted changed application evidence")
			}
			after, err := root.ReadFile(activationAppliedName)
			if change == "removed" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("missing evidence was silently recreated", err)
				}
			} else if err != nil || !bytes.Equal(after, raw) {
				t.Fatal("changed application evidence was rewritten", err)
			}
		})
	}
}

func TestCapturedAppliedApprovalRevalidatesWithoutChangingEvidence(t *testing.T) {
	policy, store, request := activationApprovalFixture(t)
	pending := approveActivationFixture(t, policy, store, request)
	if err := pending.MarkApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	approval, err := policy.verifyApprovedAt(t.Context(), store)
	if err != nil || !approval.Review().Applied {
		t.Fatal(err)
	}
	before, err := readActivationState(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := approval.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := approval.MarkApplied(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, err := readActivationState(store)
	if err != nil || before.appliedIdentity != after.appliedIdentity || !bytes.Equal(before.appliedRaw, after.appliedRaw) {
		t.Fatal("idempotent original evidence changed", err)
	}
}
