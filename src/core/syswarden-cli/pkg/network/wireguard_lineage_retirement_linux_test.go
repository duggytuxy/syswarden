//go:build linux

package network

import (
	"context"
	"errors"
	"strings"
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

func lineageCoordinatorFixture(t *testing.T) (wireGuardLineageHost, *ownedMigrationTestNFT, *string, *int) {
	t.Helper()
	migration, nft, _, _ := ownedSystemdMigrationTestHost(t)
	for count := 0; count < 8; count++ {
		plan, err := migration.inspect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if plan.State == "complete" {
			break
		}
		digest, err := OwnedSystemdWireGuardMigrationSHA256(plan)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := migration.apply(t.Context(), digest); err != nil {
			t.Fatal(err)
		}
	}
	root, uid, gid := migration.legacy.filesystemRoot, migration.legacy.expectedUID, migration.legacy.expectedGID
	if _, err := wireguardstate.PrepareRemoval(root, uid, gid); err != nil {
		t.Fatal(err)
	}
	if _, err := wireguardstate.FinalizeRemoval(root, uid, gid); err != nil {
		t.Fatal(err)
	}
	fail := ""
	mutations := 0
	view := system.WireGuardLineageHost{Schema: "syswarden-wireguard-lineage-host-v1", Manager: "systemd", SHA256: strings.Repeat("b", 64)}
	h := wireGuardLineageHost{
		legacy: migration.legacy,
		lifecycle: func(ctx context.Context) error {
			if fail == "lifecycle" {
				return errors.New("pending native transaction")
			}
			return ctx.Err()
		},
		inspectFiles: wireguardstate.InspectLineageRetirement,
		begin: func(root string, snapshot wireguardstate.LineageRetirementSnapshot, approved string, uid, gid uint32, guard func() error) (wireguardstate.LineageRetirementSnapshot, error) {
			mutations++
			return wireguardstate.BeginLineageRetirementGuarded(root, snapshot, approved, uid, gid, guard)
		},
		resume: func(root string, snapshot wireguardstate.LineageRetirementSnapshot, uid, gid uint32, guard func() error) (wireguardstate.LineageRetirementSnapshot, error) {
			mutations++
			return wireguardstate.ContinueLineageRetirementGuarded(root, snapshot, uid, gid, guard)
		},
	}
	h.inspectService = func(context.Context, string) (system.WireGuardLineageHost, error) {
		current := view
		if fail == "review-drift" {
			current.SHA256 = strings.Repeat("c", 64)
		}
		return current, nil
	}
	h.acquireService = func(_ context.Context, expected system.WireGuardLineageHost) (ownedPolicyServiceGuard, error) {
		if expected != view {
			return nil, errors.New("manager changed")
		}
		if fail == "acquire" {
			return nil, errors.New("manager custody unavailable")
		}
		return &ownedMigrationTestService{check: func() error {
			if fail == "guard" {
				return errors.New("manager inputs changed")
			}
			return nil
		}}, nil
	}
	return h, nft, &fail, &mutations
}
func TestLineageCoordinatorRequiresFreshApprovalAndNeverMutatesRuntime(t *testing.T) {
	h, nft, _, calls := lineageCoordinatorFixture(t)
	originalBatches := len(nft.base.state.batches)
	first, err := h.inspect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if first.State != "ready" || !first.SafeToApply {
		t.Fatal("completed removed lineage unavailable", first.State)
	}
	digest, err := WireGuardLineageRetirementSHA256(first)
	if err != nil {
		t.Fatal(err)
	}
	next, err := h.apply(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	if next.State != "complete" {
		t.Fatal("one uninterrupted approval must complete its reviewed inert moves", next.State)
	}
	if _, err := h.apply(t.Context(), digest); err == nil {
		t.Fatal("old approval replayed after archival phase")
	}
	for step := 0; step < 64 && next.State != "complete"; step++ {
		review, err := h.inspect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		digest, err := WireGuardLineageRetirementSHA256(review)
		if err != nil {
			t.Fatal(err)
		}
		next, err = h.apply(t.Context(), digest)
		if err != nil {
			t.Fatal(err)
		}
	}
	if next.State != "complete" || !next.RuntimeActivationPending || *calls < 2 {
		t.Fatal("archival did not complete with separate custody", next.State, *calls)
	}
	digest, err = WireGuardLineageRetirementSHA256(next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.apply(t.Context(), digest); err != nil {
		t.Fatal("completed durability continuation", err)
	}
	if len(nft.base.state.batches) != originalBatches {
		t.Fatal("archival issued a native firewall mutation")
	}
}
func TestLineageCoordinatorRefusesBeforeFileMutationWhenApprovalOrHostChanges(t *testing.T) {
	for _, variant := range []string{"wrong-approval", "review-drift", "lifecycle", "acquire", "guard", "cancelled", "active-interface", "wrong-manager"} {
		t.Run(variant, func(t *testing.T) {
			h, nft, fail, calls := lineageCoordinatorFixture(t)
			before, err := h.inspect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			digest, err := WireGuardLineageRetirementSHA256(before)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			switch variant {
			case "wrong-approval":
				digest = strings.Repeat("0", 64)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "active-interface":
				h.legacy.commandOutput = func(string, ...string) ([]byte, error) { return []byte("wg-syswarden\n"), nil }
			case "wrong-manager":
				h.legacy.isAlpine = func() bool { return true }
			default:
				*fail = variant
			}
			batches := len(nft.base.state.batches)
			if _, err := h.apply(ctx, digest); err == nil {
				t.Fatal("unsafe archival admitted", variant)
			}
			if *calls != 0 || len(nft.base.state.batches) != batches {
				t.Fatal("failed approval reached effects", variant, *calls)
			}
			current, err := wireguardstate.InspectLineageRetirement(h.legacy.filesystemRoot, h.legacy.expectedUID, h.legacy.expectedGID)
			if err != nil || current.State != "ready" {
				t.Fatal("refusal changed filesystem transaction", current.State, err)
			}
		})
	}
}
