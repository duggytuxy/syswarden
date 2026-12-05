//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

func ownedSystemdMigrationTestHost(t *testing.T) (ownedSystemdWireGuardMigrationHost, *ownedMigrationTestNFT, *string, *int) {
	t.Helper()
	base, state := newManifestLegacyWireGuardTestHost(t)
	files := legacyTestFiles(t, base.filesystemRoot)
	if err := files.MkdirAll("etc/systemd/system", 0700); err != nil {
		t.Fatal(err)
	}
	base.isAlpine = func() bool { return false }
	nft := &ownedMigrationTestNFT{base: &retirementNFTRunner{state: state, currentTable: exactWireGuardNFTJSON()}}
	base.nftRunner = nft
	fail := ""
	masked := false
	reloads := 0
	host := ownedSystemdWireGuardMigrationHost{legacy: base, lifecycle: func(ctx context.Context) error { return ctx.Err() }}
	host.inspectService = func(ctx context.Context) (system.SystemdWireGuardPolicyHost, error) {
		fence, err := wireguardstate.InspectSystemdPolicyFence(base.filesystemRoot, base.expectedUID, base.expectedGID)
		if err != nil {
			return system.SystemdWireGuardPolicyHost{}, err
		}
		raw := fmt.Sprintf("%s:%t:%d", fence.State, masked, reloads)
		return system.SystemdWireGuardPolicyHost{Schema: "syswarden-systemd-wg-policy-host-v1", SHA256: retirementDigest([]byte(raw)), MaskAcknowledged: fence.Published && masked, ManagerReloadRequired: fence.Published != masked}, ctx.Err()
	}
	host.acquireService = func(ctx context.Context, expected system.SystemdWireGuardPolicyHost, _ wireguardstate.OwnedPolicySnapshot, _ string, requireMask bool) (ownedPolicyServiceGuard, error) {
		actual, err := host.inspectService(ctx)
		if err != nil || actual != expected || requireMask && !actual.MaskAcknowledged {
			return nil, errors.New("stale or unfenced manager")
		}
		return &ownedMigrationTestService{check: func() error {
			fence, err := wireguardstate.InspectSystemdPolicyFence(base.filesystemRoot, base.expectedUID, base.expectedGID)
			if err != nil {
				return err
			}
			policy, err := wireguardstate.InspectPolicyTransition(base.filesystemRoot, base.expectedUID, base.expectedGID)
			if err != nil {
				return err
			}
			if fail != "" && (fail == "fence-"+fence.State || fail == "policy-"+policy.State) {
				return errors.New("injected systemd custody loss")
			}
			if requireMask && fence.Published && !masked {
				return errors.New("manager start exclusion lost")
			}
			return nil
		}}, nil
	}
	host.reloadManager = func(ctx context.Context, before, after func() error) error {
		if err := before(); err != nil {
			return err
		}
		if fail == "reload-before" {
			return errors.New("injected systemd custody loss")
		}
		fence, err := wireguardstate.InspectSystemdPolicyFence(base.filesystemRoot, base.expectedUID, base.expectedGID)
		if err != nil {
			return err
		}
		masked = fence.Published
		reloads++
		if fail == "reload-after" {
			return errors.New("injected systemd custody loss")
		}
		return after()
	}
	nft.beforeMutation = func() error {
		fence, err := wireguardstate.InspectSystemdPolicyFence(base.filesystemRoot, base.expectedUID, base.expectedGID)
		if err != nil || !fence.Published || !masked {
			return errors.New("runtime mutation preceded acknowledged persistent mask")
		}
		policy, err := wireguardstate.InspectPolicyTransition(base.filesystemRoot, base.expectedUID, base.expectedGID)
		if err != nil || policy.State != "intent" {
			return errors.New("runtime mutation preceded durable file intent")
		}
		return nil
	}
	return host, nft, &fail, &reloads
}
func TestOwnedSystemdMigrationRequiresNewApprovalForEveryManagerPhase(t *testing.T) {
	host, nft, _, reloads := ownedSystemdMigrationTestHost(t)
	original := ownedPolicyFixtureFiles(t, host.legacy)
	var states []string
	for phase := 0; phase < 6; phase++ {
		plan, err := host.inspect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		states = append(states, plan.State)
		if plan.State == "complete" {
			break
		}
		sha, err := OwnedSystemdWireGuardMigrationSHA256(plan)
		if err != nil {
			t.Fatal(err)
		}
		wrapped := wrapOwnedSystemdWireGuardMigration(plan)
		publicSHA, err := OwnedWireGuardMigrationSHA256(wrapped)
		if err != nil || publicSHA != sha {
			t.Fatal("public approval differs from exact native plan", err)
		}
		result, err := host.apply(t.Context(), sha)
		if err != nil {
			t.Fatal("phase", plan.State, err)
		}
		if result.State == plan.State {
			t.Fatal("phase failed to advance")
		}
		if _, err := host.apply(t.Context(), sha); err == nil {
			t.Fatal("prior phase approval replayed")
		}
		if phase < 2 && len(nft.base.state.batches) != 0 {
			t.Fatal("publication or manager reload mutated runtime")
		}
	}
	if !reflect.DeepEqual(states, []string{"ready", "reload-service-mask", "fenced", "reload-retired-mask", "finalize", "complete"}) || *reloads != 2 || len(nft.base.state.batches) != 1 {
		t.Fatal("unexpected phases or native effects", states, *reloads, nft.base.state.batches)
	}
	complete, err := host.inspect(t.Context())
	if err != nil || complete.State != "complete" || !complete.RuntimeActivationPending {
		t.Fatal("inactive completion missing", err)
	}
	files := legacyTestFiles(t, host.legacy.filesystemRoot)
	for _, name := range []string{wireguardstate.ClientConfigurationPath, wireguardstate.ForwardingConfigurationPath} {
		raw, err := files.ReadFile(strings.TrimPrefix(name, "/"))
		if err != nil || string(raw) != string(original[name]) {
			t.Fatal("credential/client bytes changed", name, err)
		}
	}
}
func TestOwnedSystemdMigrationInterruptedPhasesNeedFreshRecovery(t *testing.T) {
	for _, point := range []string{"fence-intent", "fence-staged", "fence-prepared", "fence-published", "policy-intent", "policy-prepared", "policy-server-published", "policy-pair-published", "policy-originals-archived", "policy-files-committed", "fence-retaining", "fence-retired", "policy-complete", "reload-before", "reload-after"} {
		t.Run(point, func(t *testing.T) {
			host, _, fail, _ := ownedSystemdMigrationTestHost(t)
			injected := false
			for step := 0; step < 12; step++ {
				plan, err := host.inspect(t.Context())
				if err != nil {
					t.Fatal("review", err)
				}
				if plan.State == "complete" {
					if !injected {
						t.Fatal("fault boundary not exercised")
					}
					return
				}
				sha, err := OwnedSystemdWireGuardMigrationSHA256(plan)
				if err != nil {
					t.Fatal(err)
				}
				if !injected {
					*fail = point
				}
				_, err = host.apply(t.Context(), sha)
				if err != nil {
					if !strings.Contains(err.Error(), "injected systemd custody loss") || injected {
						t.Fatal("unexpected failure", plan.State, err)
					}
					injected = true
					*fail = ""
					next, err := host.inspect(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					newSHA, err := OwnedSystemdWireGuardMigrationSHA256(next)
					if err != nil {
						t.Fatal(err)
					}
					// A refusal before any effect can retain the same plan. Every changed
					// durable phase or manager acknowledgement invalidates the old approval.
					if newSHA != sha {
						if _, err := host.apply(t.Context(), sha); err == nil {
							t.Fatal("changed phase accepted old approval")
						}
					}
				}
			}
			t.Fatal("bounded recovery did not converge")
		})
	}
}
