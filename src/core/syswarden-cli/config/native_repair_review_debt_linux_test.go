//go:build linux

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeRepairDebtAdmitsOnlyExactHarmlessReviews(t *testing.T) {
	for _, state := range []string{"preparation", "unarmed", "old-review", "foreign-schema", "unbounded-review", "activation-changed", "half-configured", "missing-preparation", "changed-registration", "changed-origin", "changed-manager", "unknown-preparation", "unknown-execution", "armed", "forged-closed", "pending", "symlink", "wrong-digest", "noncanonical", "hardlink"} {
		t.Run(state, func(t *testing.T) {
			fixture := newNativeRepairDebtFixture(t, true)
			execution := fixture.plan
			plan := nativeRepairDebtPreparation{Schema: "syswarden-native-repair-preparation/v1", Operation: nativeRepairDebtOperation, Source: execution.Source, Registration: execution.Registration, NativeManager: execution.NativeManager, PreparedAtUnix: 1700000000, ExpiresAtUnix: 1700003600, ActivationAuthorityUnchanged: true}
			switch state {
			case "foreign-schema":
				plan.Schema = "syswarden-native-update-preparation/v1"
			case "unbounded-review":
				plan.ExpiresAtUnix++
			case "activation-changed":
				plan.ActivationAuthorityUnchanged = false
			case "half-configured":
				plan.Registration.State = "half-configured"
			}
			encode := func(value any) []byte {
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				return append(raw, '\n')
			}
			raw := encode(plan)
			if state == "noncanonical" {
				raw = append([]byte(" "), raw...)
			}
			digest := nativeDebtDigest(raw)
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			prepPath := filepath.Join(root, "preparation-"+digest)
			if state != "missing-preparation" {
				if err := os.Mkdir(prepPath, 0700); err != nil {
					t.Fatal(err)
				}
				file := filepath.Join(prepPath, "plan.json")
				if err := os.WriteFile(file, raw, 0600); err != nil {
					t.Fatal(err)
				}
				switch state {
				case "unknown-preparation":
					if err := os.WriteFile(filepath.Join(prepPath, "approval.json"), []byte("{}\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					target := filepath.Join(t.TempDir(), "plan.json")
					if err := os.Rename(file, target); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(target, file); err != nil {
						t.Fatal(err)
					}
				case "hardlink":
					if err := os.Link(file, filepath.Join(t.TempDir(), "linked")); err != nil {
						t.Fatal(err)
					}
				case "wrong-digest":
					if err := os.Rename(prepPath, filepath.Join(root, "preparation-"+strings.Repeat("f", 64))); err != nil {
						t.Fatal(err)
					}
				}
			}
			if state != "preparation" && state != "old-review" {
				execution.PreparationSHA256 = digest
				switch state {
				case "changed-registration":
					execution.Registration.Version = "5.00.2"
				case "changed-origin":
					execution.Source.Origin.TerminalClosureSHA256 = strings.Repeat("e", 64)
				case "changed-manager":
					execution.NativeManager.Identity.Inode++
				}
				executionRaw := encode(execution)
				executionPath := filepath.Join(root, "execution-"+nativeDebtDigest(executionRaw))
				if err := os.Mkdir(executionPath, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(executionPath, "execution-plan.json"), executionRaw, 0600); err != nil {
					t.Fatal(err)
				}
				marker := map[string]string{"unknown-execution": "foreign.json", "armed": "armed.json", "forged-closed": "terminal-closed.json"}[state]
				if marker != "" {
					if err := os.WriteFile(filepath.Join(executionPath, marker), []byte("{}\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if state == "pending" {
				if err := os.Mkdir(filepath.Join(root, ".pending-abandoned"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			err := verifyNativeRepairDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			if (err == nil) != (state == "preparation" || state == "unarmed" || state == "old-review") {
				t.Fatal("incorrect harmless review admission", state, err)
			}
		})
	}
}
