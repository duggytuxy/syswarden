//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"syswarden-cli/pkg/cronstate"
	"testing"
)

func TestActivationHostBindsIndependentNFTBeforeApproval(t *testing.T) {
	for _, kind := range []string{"unchanged", "changed", "unavailable", "empty", "malformed", "nil"} {
		t.Run(kind, func(t *testing.T) {
			digest := strings.Repeat("a", 64)
			failed := false
			calls := 0
			observeNFT := func(context.Context) (string, error) {
				calls++
				if failed {
					return "", errors.New("independent kernel observation unavailable")
				}
				return digest, nil
			}
			observeHost := func(context.Context) (activationHostState, error) {
				return activationHostState{Schema: "fixture", Manager: "systemd", Backend: "keep"}, nil
			}
			if kind == "empty" {
				digest = ""
			}
			if kind == "malformed" {
				digest = "private raw operational evidence"
			}
			if kind == "nil" {
				observeNFT = nil
			}
			observation, err := captureActivationHostWithNFT(t.Context(), observeHost, observeNFT)
			if kind == "empty" || kind == "malformed" || kind == "nil" {
				if err == nil {
					t.Fatal("activation captured without complete independent kernel evidence")
				}
				if strings.Contains(err.Error(), digest) && digest != "" {
					t.Fatal("kernel evidence exposed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if calls != 2 {
				t.Fatalf("kernel evidence was not independently rechecked: %d", calls)
			}
			if strings.Contains(strings.Join(observation.Summary(), " "), digest) {
				t.Fatal("private kernel digest exposed")
			}
			if kind == "changed" {
				digest = strings.Repeat("b", 64)
			}
			if kind == "unavailable" {
				failed = true
			}
			err = observation.Revalidate(t.Context())
			if (err == nil) != (kind == "unchanged") {
				t.Fatalf("host authority ignored kernel observation: %v", err)
			}
		})
	}
}

func TestActivationHostNFTCaptureRefusesMixedOrCancelledObservation(t *testing.T) {
	for _, kind := range []string{"drift", "cancelled", "nil-host"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			nft := func(context.Context) (string, error) {
				calls++
				if calls == 1 {
					return strings.Repeat("a", 64), nil
				}
				return strings.Repeat("b", 64), nil
			}
			host := func(context.Context) (activationHostState, error) { return activationHostState{Schema: "fixture"}, nil }
			ctx := t.Context()
			if kind == "cancelled" {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			}
			if kind == "nil-host" {
				host = nil
			}
			if _, err := captureActivationHostWithNFT(ctx, host, nft); err == nil {
				t.Fatal("incomplete kernel capture accepted")
			}
			if kind != "drift" && calls != 0 {
				t.Fatal("invalid or cancelled observer dispatched a kernel command")
			}
		})
	}
}

func TestActivationHostRetainsOriginalServiceOnlyEncoding(t *testing.T) {
	// Compare the explicit pre-extension structure, not a second copy of the new type.
	type originalState struct {
		PlatformProofSHA256 string
		CronProofSHA256     string
		Schema              string
		Manager             string
		Backend             string
		Services            []activationHostService
		Scheduler           CronDProviderEvidence
		Cron                cronstate.Inspection
		Interfaces          []activationHostInterface
	}
	before, err := json.Marshal(originalState{Schema: "fixture", Manager: "systemd", Backend: "keep"})
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(activationHostState{Schema: "fixture", Manager: "systemd", Backend: "keep"})
	if err != nil || string(before) != string(after) {
		t.Fatal("existing native service-only observations changed encoding", err)
	}
}
