//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"syswarden-cli/config"

	"github.com/spf13/cobra"
)

func TestConfigMigrationPublishesFilesWithoutFirewallRecovery(t *testing.T) {
	for _, command := range []*cobra.Command{configMigrateCmd, migrateConfigCmd} {
		for _, blocked := range []string{"", "native", "module", "firewall"} {
			t.Run(command.CommandPath()+"/"+blocked, func(t *testing.T) {
				oldNative, oldModule := verifyNativeUpdateDebtHook, refusePendingModuleEditHook
				oldFirewall, oldRecovery := refusePendingFirewallTransactionHook, recoverPendingFirewallTransactionHook
				oldApproval := prepareConfigurationActivationHook
				t.Cleanup(func() {
					verifyNativeUpdateDebtHook, refusePendingModuleEditHook = oldNative, oldModule
					refusePendingFirewallTransactionHook, recoverPendingFirewallTransactionHook = oldFirewall, oldRecovery
					prepareConfigurationActivationHook = oldApproval
				})
				var calls []string
				failure := errors.New("retained transaction requires independent recovery")
				observe := func(name string) error {
					calls = append(calls, name)
					if name == blocked {
						return failure
					}
					return nil
				}
				verifyNativeUpdateDebtHook = func(context.Context) error { return observe("native") }
				refusePendingModuleEditHook = func() error { return observe("module") }
				refusePendingFirewallTransactionHook = func() error { return observe("firewall") }
				recoverPendingFirewallTransactionHook = func() error { t.Fatal("file migration ran firewall recovery or created its runtime lock"); return nil }
				prepareConfigurationActivationHook = func(*cobra.Command) error { t.Fatal("file migration attempted runtime activation"); return nil }
				root := t.TempDir()
				source, destination := filepath.Join(root, "historical.conf"), filepath.Join(root, "configuration")
				original := []byte(config.DefaultConfig)
				if err := os.WriteFile(source, original, 0600); err != nil {
					t.Fatal(err)
				}
				before, err := os.Stat(source)
				if err != nil {
					t.Fatal(err)
				}
				preserveCommandFlags(t, command, "source", "output", "dry-run")
				args := []string{"migrate-config", "--source", source, "--output", destination, "--dry-run=false"}
				if command == configMigrateCmd {
					args = append([]string{"config", "migrate"}, args[1:]...)
				}
				_, err = executeRootCobraLifecycle(t, args, func() { t.Fatal("migration normalized unrelated runtime configuration") })
				want := []string{"native", "module", "firewall"}
				switch blocked {
				case "native":
					want = want[:1]
				case "module":
					want = want[:2]
				}
				if !reflect.DeepEqual(calls, want) {
					t.Fatalf("read-only guards=%v, want %v", calls, want)
				}
				if blocked == "" {
					if err != nil {
						t.Fatal(err)
					}
					if _, err := config.ValidateModularConfig(destination); err != nil {
						t.Fatalf("migrated policy is invalid: %v", err)
					}
				} else {
					if !errors.Is(err, failure) {
						t.Fatalf("pending state was not refused: %v", err)
					}
					if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("refused migration published a destination: %v", err)
					}
				}
				retained := source
				if blocked == "" {
					retained += ".migrated"
					if _, err := os.Lstat(source); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("successful migration did not retain the source at its documented backup path: %v", err)
					}
				}
				after, err := os.Stat(retained)
				if err != nil {
					t.Fatal(err)
				}
				actual, err := os.ReadFile(retained) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil || !bytes.Equal(actual, original) || !os.SameFile(before, after) || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
					t.Fatalf("migration changed source custody: %v", err)
				}
			})
		}
	}
}
