//go:build linux

package network

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"syswarden-cli/pkg/system"
	"syswarden-cli/pkg/wireguardstate"
	"testing"
)

type ownedMigrationTestService struct {
	check  func() error
	closed bool
}

func (s *ownedMigrationTestService) Revalidate(ctx context.Context) error {
	if s.closed {
		return errors.New("service guard closed")
	}
	return errors.Join(ctx.Err(), s.check())
}
func (s *ownedMigrationTestService) Close() error { s.closed = true; return nil }

type ownedMigrationTestNFT struct {
	base           *retirementNFTRunner
	beforeMutation func() error
}

func (n *ownedMigrationTestNFT) Run(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) == 1 && strings.HasPrefix(args[0], "delete ") {
		if n.beforeMutation != nil {
			if err := n.beforeMutation(); err != nil {
				return nil, err
			}
		}
		if args[0] != "delete table inet handle 7;\n" {
			return nil, errors.New("attempted broader runtime mutation")
		}
		n.base.state.batches = append(n.base.state.batches, args[0])
		n.base.state.tablePresent = false
		return nil, nil
	}
	return n.base.Run(ctx, args...)
}
func ownedMigrationTestHost(t *testing.T) (ownedWireGuardMigrationHost, *ownedMigrationTestNFT, *string) {
	t.Helper()
	base, state := newManifestLegacyWireGuardTestHost(t)
	files := legacyTestFiles(t, base.filesystemRoot)
	for _, name := range []string{"etc/init.d", "etc/conf.d"} {
		if err := files.MkdirAll(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := files.Symlink(wireguardstate.OpenRCServiceLinkTarget, strings.TrimPrefix(wireguardstate.OpenRCServiceLinkPath, "/")); err != nil {
		t.Fatal(err)
	}
	link, present, err := wireguardstate.InspectOpenRCServiceLink(base.filesystemRoot, base.expectedUID, base.expectedGID)
	if err != nil || !present {
		t.Fatal(err)
	}
	manifest, err := wireguardstate.CaptureManifest(base.filesystemRoot, base.expectedUID, base.expectedGID)
	if err != nil {
		t.Fatal(err)
	}
	manifest.OpenRCServiceLink = &link
	raw, err := canonicalWireGuardManifestBytes(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.WriteFile(strings.TrimPrefix(wireguardstate.ManifestPath, "/"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	base.isAlpine = func() bool { return true }
	nft := &ownedMigrationTestNFT{base: &retirementNFTRunner{state: state, currentTable: exactWireGuardNFTJSON()}}
	base.nftRunner = nft
	fail := ""
	view := system.OpenRCWireGuardPolicyHost{Schema: "syswarden-openrc-wg-policy-host-v1", SHA256: strings.Repeat("b", 64)}
	host := ownedWireGuardMigrationHost{legacy: base, lifecycle: func(ctx context.Context) error { return ctx.Err() }, inspectService: func(context.Context) (system.OpenRCWireGuardPolicyHost, error) { return view, nil }}
	host.acquireService = func(ctx context.Context, expected system.OpenRCWireGuardPolicyHost, _ wireguardstate.OwnedPolicySnapshot, _ string) (ownedPolicyServiceGuard, error) {
		if expected != view {
			return nil, errors.New("stale service view")
		}
		return &ownedMigrationTestService{check: func() error {
			fence, err := wireguardstate.InspectOpenRCPolicyFence(base.filesystemRoot, base.expectedUID, base.expectedGID)
			if err != nil {
				return err
			}
			policy, err := wireguardstate.InspectPolicyTransition(base.filesystemRoot, base.expectedUID, base.expectedGID)
			if err != nil {
				return err
			}
			if fail != "" && (fail == "fence-"+fence.State || fail == "policy-"+policy.State) {
				return errors.New("injected native custody loss")
			}
			return nil
		}}, nil
	}
	return host, nft, &fail
}

func TestOwnedInactiveMigrationPreservesCredentialsAndRequiresFreshRecoveryApproval(t *testing.T) {
	for _, point := range []string{"none", "fence-intent", "fence-staged", "fence-prepared", "fence-published", "policy-intent", "policy-prepared", "policy-server-published", "policy-pair-published", "policy-originals-archived", "policy-files-committed", "fence-retaining", "fence-retired", "policy-complete"} {
		t.Run(point, func(t *testing.T) {
			host, nft, fail := ownedMigrationTestHost(t)
			original := ownedPolicyFixtureFiles(t, host.legacy)
			plan, err := host.inspect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			approved, err := OwnedWireGuardMigrationSHA256(plan)
			if err != nil {
				t.Fatal(err)
			}
			*fail = point
			result, err := host.apply(t.Context(), approved)
			if point == "none" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), "injected native custody loss") {
					t.Fatal("expected interruption missing", err)
				}
				*fail = ""
				if _, err := host.apply(t.Context(), approved); err == nil {
					t.Fatal("old approval replayed after publication changed")
				}
				pending, err := host.inspect(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				reviewed, err := OwnedWireGuardMigrationSHA256(pending)
				if err != nil {
					t.Fatal(err)
				}
				result, err = host.apply(t.Context(), reviewed)
				if err != nil {
					t.Fatal("reviewed continuation failed", err)
				}
			}
			if result.State != "complete" || !result.RuntimeActivationPending || nft.base.state.tablePresent || len(nft.base.state.batches) != 1 {
				t.Fatal("migration did not retain inactive acceptance boundary", result.State)
			}
			after := ownedPolicyFixtureFiles(t, host.legacy)
			for _, name := range []string{wireguardstate.ClientConfigurationPath, wireguardstate.ForwardingConfigurationPath} {
				if !bytes.Equal(original[name], after[name]) {
					t.Fatal("companion changed", name)
				}
			}
			target, err := wireguardstate.ScopedServerConfiguration(original[wireguardstate.ServerConfigurationPath])
			if err != nil || !bytes.Equal(target, after[wireguardstate.ServerConfigurationPath]) {
				t.Fatal("server changed beyond scoped hook", err)
			}
			files := legacyTestFiles(t, host.legacy.filesystemRoot)
			for originalPath, archive := range map[string]string{wireguardstate.ServerConfigurationPath: wireguardstate.PolicyTransitionServerArchivePath, wireguardstate.ManifestPath: wireguardstate.PolicyTransitionManifestArchivePath} {
				wire, err := files.ReadFile(strings.TrimPrefix(archive, "/"))
				if err != nil || !bytes.Equal(wire, original[originalPath]) {
					t.Fatal("original bytes changed", archive, err)
				}
			}
			if err := wireguardstate.RefusePendingPolicyTransition(host.legacy.filesystemRoot); err != nil {
				t.Fatal(err)
			}
			before := ownedPolicyFixtureFiles(t, host.legacy)
			complete, err := host.inspect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			digest, err := OwnedWireGuardMigrationSHA256(complete)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := host.apply(t.Context(), digest); err != nil {
				t.Fatal("exact completed synchronization failed", err)
			}
			if !reflect.DeepEqual(before, ownedPolicyFixtureFiles(t, host.legacy)) || len(nft.base.state.batches) != 1 {
				t.Fatal("completion synchronization replayed migration")
			}
		})
	}
}

func TestOwnedInactiveMigrationRefusesStaleAndUnsafeInputsBeforeMutation(t *testing.T) {
	for _, kind := range []string{"approval", "source", "active-interface", "lifecycle", "service", "nft", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host, nft, _ := ownedMigrationTestHost(t)
			plan, err := host.inspect(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			approved, err := OwnedWireGuardMigrationSHA256(plan)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "approval":
				approved = strings.Repeat("0", 64)
			case "source":
				if err := legacyTestFiles(t, host.legacy.filesystemRoot).WriteFile(strings.TrimPrefix(wireguardstate.ClientConfigurationPath, "/"), []byte("administrator replacement\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "active-interface":
				host.legacy.commandOutput = func(name string, args ...string) ([]byte, error) {
					if name == "wg" && strings.Join(args, " ") == "show interfaces" {
						return []byte("wg-syswarden\n"), nil
					}
					return nil, errors.New("unexpected native inspection")
				}
			case "lifecycle":
				host.lifecycle = func(context.Context) error { return errors.New("pending lifecycle debt") }
			case "service":
				host.inspectService = func(context.Context) (system.OpenRCWireGuardPolicyHost, error) {
					return system.OpenRCWireGuardPolicyHost{}, errors.New("manager changed")
				}
			case "nft":
				nft.base.currentTable = bytes.ReplaceAll(exactWireGuardNFTJSON(), []byte("syswarden-wg-v1:"), []byte("administrator:"))
			}
			before := ownedPolicyFixtureFiles(t, host.legacy)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if kind == "cancelled" {
				cancel()
			}
			if _, err := host.apply(ctx, approved); err == nil {
				t.Fatal("unsafe apply accepted", kind)
			}
			if !reflect.DeepEqual(before, ownedPolicyFixtureFiles(t, host.legacy)) || len(nft.base.state.batches) != 0 {
				t.Fatal("refused apply changed source")
			}
			if _, err := legacyTestFiles(t, host.legacy.filesystemRoot).Lstat(strings.TrimPrefix(wireguardstate.OpenRCPolicyFenceIntentPath, "/")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refused apply published service intent", err)
			}
		})
	}
}
