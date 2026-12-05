//go:build linux

package system

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"syswarden-cli/pkg/cronstate"
)

func TestActivationSelectedFeedRejectsLegacyBeforeKernelReview(t *testing.T) {
	state := activationHostState{Schema: "fixture", Cron: cronstate.Inspection{LegacyFeedCount: 1}}
	host := func(context.Context) (activationHostState, error) { return state, nil }
	nft := func(context.Context) (string, error) {
		t.Fatal("incompatible feed policy reached kernel review")
		return "", errors.New("unexpected kernel query")
	}
	if _, err := captureSelectedActivationHostWithNFT(t.Context(), host, nft, false); err == nil {
		t.Fatal("unselected legacy feed received a review")
	}
}

func TestActivationSelectedFeedPreservesExistingDigestAndOwnedRetirement(t *testing.T) {
	for _, test := range []struct {
		name     string
		selected bool
		cron     cronstate.Inspection
	}{
		{"selected-legacy", true, cronstate.Inspection{LegacyFeedCount: 1}},
		{"unselected-empty", false, cronstate.Inspection{}},
		{"unselected-owned", false, cronstate.Inspection{OwnedFeed: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := activationHostState{Schema: "fixture", Manager: "systemd", Backend: "keep", Cron: test.cron}
			host := func(context.Context) (activationHostState, error) { return state, nil }
			nft := func(context.Context) (string, error) { return strings.Repeat("a", 64), nil }
			before, err := captureActivationHostWithNFT(t.Context(), host, nft)
			if err != nil {
				t.Fatal(err)
			}
			after, err := captureSelectedActivationHostWithNFT(t.Context(), host, nft, test.selected)
			if err != nil {
				t.Fatal(err)
			}
			if before.Digest() != after.Digest() || !reflect.DeepEqual(before.Summary(), after.Summary()) {
				t.Fatal("existing host encoding or summary changed")
			}
			if !test.selected {
				state.Cron.LegacyFeedCount = 1
				if err := after.Revalidate(t.Context()); err == nil {
					t.Fatal("known incompatible feed appeared after review")
				}
			}
		})
	}
}

func TestActivationExactApprovalFeedPreflightHasNoRecovery(t *testing.T) {
	expected := errors.New("synthetic unavailable host evidence")
	for _, kind := range []string{"selected", "legacy", "owned", "empty", "unavailable", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			host := func(context.Context) (cronstate.Inspection, error) {
				calls++
				if kind == "selected" || kind == "cancelled" {
					t.Fatal("unneeded or cancelled observation dispatched")
				}
				if kind == "unavailable" {
					return cronstate.Inspection{}, expected
				}
				state := cronstate.Inspection{}
				state.LegacyFeedCount = 0
				if kind == "legacy" {
					state.LegacyFeedCount = 1
				}
				state.OwnedFeed = kind == "owned"
				return state, nil
			}
			ctx := t.Context()
			if kind == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := preflightActivationFeedSelectionWith(ctx, kind == "selected", host)
			wantErr := kind == "legacy" || kind == "unavailable" || kind == "cancelled"
			if (err != nil) != wantErr {
				t.Fatalf("wrong readiness result: %v", err)
			}
			if kind == "unavailable" && !errors.Is(err, expected) {
				t.Fatal("host error changed", err)
			}
			if kind == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation changed", err)
			}
			if kind != "selected" && kind != "cancelled" && calls != 1 {
				t.Fatal("unexpected observer calls", calls)
			}
		})
	}
}
