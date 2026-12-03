//go:build linux

package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestLoadedActivationIsBoundToConsumedProductionInputs(t *testing.T) {
	t.Cleanup(viper.Reset)
	root, store, record := coreApprovedFixture(t)
	if _, err := loadApprovedConfigDirectory(t.Context(), root, store, activationFixtureOwnerUID(t)); err != nil {
		t.Fatal(err)
	}
	got, err := LoadedActivationPolicy()
	if err != nil || got.Schema != "syswarden-core-loaded-policy-v2" || got.PolicySHA256 != record.PolicySHA256 || got.HostSHA256 != record.HostSHA256 || !activationHex(got.ApprovalSHA256) || !activationHex(got.SettingsSHA256) {
		t.Fatal(got, err)
	}
	// Later disk content is not falsely reported as already consumed.
	dir, err := os.OpenRoot(filepath.Join(root, "modules"))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := dir.WriteFile("10-network.toml", []byte("[network.blocklists]\nlist_choice='1'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	after, err := LoadedActivationPolicy()
	if err != nil || after != got {
		t.Fatal("disk was substituted for loaded configuration", after, err)
	}
	viper.Set("network.blocklists.list_choice", "1")
	if _, err := LoadedActivationPolicy(); err == nil {
		t.Fatal("changed in-memory policy retained consumption evidence")
	}
}

func TestLoadedActivationDoesNotSurviveFailedOrInspectionLoad(t *testing.T) {
	for _, kind := range []string{"missing-approval", "cancelled", "inspection"} {
		t.Run(kind, func(t *testing.T) {
			t.Cleanup(viper.Reset)
			root, store, _ := coreApprovedFixture(t)
			uid := activationFixtureOwnerUID(t)
			if _, err := loadApprovedConfigDirectory(t.Context(), root, store, uid); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadedActivationPolicy(); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "missing-approval":
				d, err := os.OpenRoot(store)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close()
				if err := d.Remove(activationApprovedName); err != nil {
					t.Fatal(err)
				}
				if _, err := loadApprovedConfigDirectory(t.Context(), root, store, uid); err == nil {
					t.Fatal("missing authority accepted")
				}
			case "cancelled":
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if _, err := loadApprovedConfigDirectory(ctx, root, store, uid); err == nil {
					t.Fatal("cancellation accepted")
				}
			case "inspection":
				if _, err := LoadConfigDirectory(root); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := LoadedActivationPolicy(); err == nil {
				t.Fatal("old production receipt survived unaccepted loading")
			}
		})
	}
}

func TestLoadedActivationRejectsDifferentExecutableBeforeRuntimeAcceptance(t *testing.T) {
	for _, scenario := range []string{"exact", "different", "legacy"} {
		t.Run(scenario, func(t *testing.T) {
			t.Cleanup(viper.Reset)
			root, store, record := coreApprovedFixture(t)
			uid := activationFixtureOwnerUID(t)
			actual, err := runningCoreExecutableSHA256(uid)
			if err != nil {
				t.Fatal(err)
			}
			if scenario != "legacy" {
				record.Schema = activationExecutableApprovalSchema
				record.CoreExecutableSHA256 = actual
			}
			if scenario == "different" {
				record.CoreExecutableSHA256 = strings.Repeat("0", 64)
			}
			raw, err := activationCanonical(record)
			if err != nil {
				t.Fatal(err)
			}
			directory, err := os.OpenRoot(store)
			if err != nil {
				t.Fatal(err)
			}
			defer directory.Close()
			if err := directory.WriteFile(activationApprovedName, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err = loadApprovedConfigDirectory(t.Context(), root, store, uid)
			if scenario == "different" {
				if err == nil {
					t.Fatal("different executable accepted")
				}
				if _, err := LoadedActivationPolicy(); err == nil {
					t.Fatal("failed executable retained runtime receipt")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				loaded, err := LoadedActivationPolicy()
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "exact" && loaded.CoreExecutableSHA256 != actual {
					t.Fatal("loaded image is not bound")
				}
				if scenario == "legacy" && RequireExecutableBoundActivation() == nil {
					t.Fatal("legacy approval supplied new executable authority")
				}
			}
		})
	}
}
