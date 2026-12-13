package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"syswarden-cli/config"

	"github.com/spf13/cobra"
)

// Extract the archived table from the immutable v4.10.4 fixture. Only the
// migration reader needs to know the retired integration's spelling.
func legacyReportingTable(t *testing.T, secret string) string {
	t.Helper()
	raw, err := os.ReadFile("../config/historical_defaults_v4104.json")
	if err != nil {
		t.Fatal(err)
	}
	var files map[string]string
	if err := json.Unmarshal(raw, &files); err != nil {
		t.Fatal(err)
	}
	module := files["modules/40-integrations.toml"]
	first, _, ok := strings.Cut(module, "\n\n")
	if !ok || !strings.Contains(first, "api_key = ''") || !strings.Contains(first, "enabled = false") {
		t.Fatal("historical integration fixture is incomplete")
	}
	first = strings.Replace(first, "api_key = ''", "api_key = '"+secret+"'", 1)
	return strings.Replace(first, "enabled = false", "enabled = true", 1) + "\n"
}

func TestReportingRetirementMigration(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags []string
	}{
		{"review", []string{"--dry-run"}},
		{"apply", nil},
		{"source", []string{"--source=/unused"}},
		{"output", []string{"--output=/unused"}},
		{"config", []string{"--config=/unused"}},
		{"incomplete", nil},
		{"pending", nil},
		{"wireguard", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, output := configUserReviewFixture(t)
			previousOutput := configMigrateCmd.OutOrStdout()
			configMigrateCmd.SetOut(output)
			t.Cleanup(func() { configMigrateCmd.SetOut(previousOutput) })
			// Cobra retains flag state across invocations within a test process.
			configMigrateCmd.InheritedFlags()
			for _, name := range []string{"source", "output", "dry-run", "config", "retire-reporting"} {
				preserveCommandFlags(t, configMigrateCmd, name)
				flag := configMigrateCmd.Flags().Lookup(name)
				if err := flag.Value.Set(flag.DefValue); err != nil {
					t.Fatal(err)
				}
				flag.Changed = false
			}
			oldNative, oldApproval := verifyNativeUpdateDebtHook, prepareConfigurationActivationHook
			t.Cleanup(func() {
				verifyNativeUpdateDebtHook, prepareConfigurationActivationHook = oldNative, oldApproval
			})
			verifyNativeUpdateDebtHook = func(context.Context) error { return nil }
			prepareConfigurationActivationHook = func(*cobra.Command) error {
				t.Fatal("retirement attempted activation")
				return nil
			}
			pending := errors.New("unresolved policy transaction")
			if tc.name == "pending" {
				refusePendingFirewallTransactionHook = func() error { return pending }
			} else if tc.name == "wireguard" {
				preflightWireGuardPolicyTransition = func() error { return pending }
			}
			if tc.name == "incomplete" {
				if err := os.Remove(filepath.Join(root, "modules", "10-network.toml")); err != nil {
					t.Fatal(err)
				}
			}
			secret := strings.Repeat("a7", 40)
			const keep = "\n[user]\nprofile_name = 'Preserved'\n"
			const name = "modules/99-user.toml"
			// The v4 fixture predates the v5 default-creation receipt. Give it
			// a distinct inode so a current receipt never authorizes this edit.
			fixture, err := os.OpenRoot(root)
			if err != nil {
				t.Fatal(err)
			}
			defer fixture.Close()
			if err := fixture.Remove(name); err != nil {
				t.Fatal(err)
			}
			if err := fixture.WriteFile(name, []byte(legacyReportingTable(t, secret)+keep), 0600); err != nil {
				t.Fatal(err)
			}
			before := snapshotRegularFiles(t, root)
			args := append([]string{"config", "migrate", "--retire-reporting"}, tc.flags...)
			rootOutput, err := executeRootCobraLifecycle(t, args, func() { t.Fatal("retirement loaded runtime configuration") })
			out := rootOutput + output.String()
			if strings.Contains(out, secret) || (err != nil && strings.Contains(err.Error(), secret)) {
				t.Fatal("retirement exposed the legacy credential")
			}
			after := snapshotRegularFiles(t, root)
			if tc.name == "apply" {
				if err != nil || strings.Contains(after[name], secret) || !strings.Contains(after[name], keep) {
					t.Fatal("retirement did not preserve unrelated policy while dropping the credential", err)
				}
				if _, err := config.CaptureActivationPolicy(t.Context(), root); err != nil {
					t.Fatal("clean policy cannot enter separate activation review", err)
				}
				delete(before, name)
				delete(after, name)
			} else if tc.name == "review" {
				if err != nil || !strings.Contains(out, "[DRY RUN]") {
					t.Fatal("dry run did not confirm read-only inspection", err)
				}
			} else if err == nil || ((tc.name == "pending" || tc.name == "wireguard") && !errors.Is(err, pending)) {
				t.Fatal("unsafe retirement was not refused", err)
			}
			if !reflect.DeepEqual(before, after) {
				t.Fatal("retirement changed files outside the requested scope")
			}
		})
	}
}

func TestConfigMenuRefusesImportedRetiredCredentials(t *testing.T) {
	root, output := configUserReviewFixture(t)
	secret := strings.Repeat("a7", 40)
	source := filepath.Join(t.TempDir(), "historical.toml")
	if err := os.WriteFile(source, []byte(legacyReportingTable(t, secret)), 0600); err != nil {
		t.Fatal(err)
	}
	before := snapshotRegularFiles(t, root)
	configCmd.SetIn(&configReviewInput{output: output, lines: []string{"8", source, "APPROVE", "0"}})
	err := configCmd.RunE(configCmd, nil)
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(output.String(), secret) ||
		strings.Contains(output.String(), "Type 'publish ") || !reflect.DeepEqual(before, snapshotRegularFiles(t, root)) {
		t.Fatal("the import must refuse the retired credential before review without disclosure or publication")
	}
}
