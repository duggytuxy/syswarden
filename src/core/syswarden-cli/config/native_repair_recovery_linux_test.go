//go:build linux

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeRepairRootTerminalFixture(t *testing.T) (string, *nativeRepairDebtFixture) {
	t.Helper()
	initial := newNativeRepairDebtFixture(t, true)
	plan := nativeRepairDebtPreparation{Schema: "syswarden-native-repair-preparation/v1", Operation: nativeRepairDebtOperation, Source: initial.plan.Source, Registration: initial.plan.Registration, NativeManager: initial.plan.NativeManager, PreparedAtUnix: 1700000000, ExpiresAtUnix: 1700003600, ActivationAuthorityUnchanged: true}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	digest := nativeDebtDigest(raw)
	execution, err := nativeRepairDebtPreparationExecution(plan, digest)
	if err != nil {
		t.Fatal(err)
	}
	executionRaw, err := json.Marshal(execution)
	if err != nil {
		t.Fatal(err)
	}
	executionRaw = append(executionRaw, '\n')
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	preparation := filepath.Join(root, "preparation-"+digest)
	if err := os.Mkdir(preparation, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(preparation, "plan.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	fixture := newNativeRepairDebtFixtureAt(t, true, digest, filepath.Join(root, "execution-"+nativeDebtDigest(executionRaw)))
	if fixture.digest != nativeDebtDigest(executionRaw) {
		t.Fatal("fixture source differs from exact preparation")
	}
	return root, fixture
}

func nativeRepairRecoveryDebtFixture(t *testing.T, fixture *nativeRepairDebtFixture, action string) nativeRepairDebtRecovery {
	t.Helper()
	observation := fixture.plan.Source.Observation
	if action == "finalize-positive-result" {
		if err := json.Unmarshal(fixture.records["observed.json"], &observation); err != nil {
			t.Fatal(err)
		}
	}
	evidence := map[string]string{}
	for _, name := range nativeRepairDebtRecoveryEvidence(action, nativeRepairDebtPhases(false)) {
		evidence[name] = nativeDebtDigest(fixture.records[name])
	}
	return nativeRepairDebtRecovery{"syswarden-native-repair-recovery/v1", fixture.digest, nativeRepairDebtRecoveryPurpose, action, observation, fixture.plan.Registration, evidence, true}
}

func TestNativeRepairRootConsumesOnlyPositiveOrUnattemptedRecovery(t *testing.T) {
	for _, state := range []string{"positive", "finalized", "cancelled", "unclosed-approval", "wrong-purpose", "wrong-action", "changed-observation", "changed-registration", "missing-evidence", "foreign-evidence", "foreign-approval", "cancelled-with-helper", "cancelled-with-start", "cancelled-with-result", "foreign-closure", "positive-recovery-mismatch"} {
		t.Run(state, func(t *testing.T) {
			root, fixture := nativeRepairRootTerminalFixture(t)
			positive := state == "positive" || state == "finalized" || state == "positive-recovery-mismatch"
			if state != "positive" {
				action := "cancel-unattempted-approval"
				if positive {
					action = "finalize-positive-result"
				}
				recovery := nativeRepairRecoveryDebtFixture(t, fixture, action)
				switch state {
				case "wrong-purpose":
					recovery.Purpose = nativeRepairDebtPurpose
				case "wrong-action":
					recovery.Action = "retry-native"
				case "changed-observation":
					recovery.Observation.HostSHA256 = strings.Repeat("e", 64)
				case "changed-registration":
					recovery.Registration.State = "unpacked"
				case "missing-evidence":
					delete(recovery.Evidence, "execution-approval.json")
				case "foreign-evidence":
					recovery.Evidence["native-dispatch-intent.json"] = strings.Repeat("e", 64)
				case "positive-recovery-mismatch":
					recovery.Evidence["native-result.json"] = strings.Repeat("e", 64)
				}
				fixture.write(t, "recovery-approval.json", recovery)
				if positive {
					var closure nativeRepairDebtClosure
					if err := json.Unmarshal(fixture.records["terminal-closed.json"], &closure); err != nil {
						t.Fatal(err)
					}
					closure.Records["recovery-approval.json"] = nativeDebtDigest(fixture.records["recovery-approval.json"])
					fixture.write(t, "terminal-closed.json", closure)
				} else {
					entries, err := os.ReadDir(fixture.path)
					if err != nil {
						t.Fatal(err)
					}
					for _, entry := range entries {
						if entry.Name() != "execution-plan.json" && entry.Name() != "execution-approval.json" && entry.Name() != "recovery-approval.json" {
							if err := os.Remove(filepath.Join(fixture.path, entry.Name())); err != nil {
								t.Fatal(err)
							}
						}
					}
					closed := nativeRepairDebtCancelled{"syswarden-native-repair-cancelled/v1", fixture.digest, nativeDebtDigest(fixture.records["recovery-approval.json"]), true}
					if state == "foreign-closure" {
						closed.RecoverySHA256 = strings.Repeat("f", 64)
					}
					if state != "unclosed-approval" {
						fixture.write(t, "recovery-closed.json", closed)
					}
					if state == "foreign-approval" {
						fixture.write(t, "execution-approval.json", nativeRepairDebtApproval{"syswarden-native-update-approval/v1", fixture.digest, nativeRepairDebtPurpose})
					}
					if name := map[string]string{"cancelled-with-helper": "repair-helper", "cancelled-with-start": "native-started.json", "cancelled-with-result": "native-result.json"}[state]; name != "" {
						fixture.raw(t, name, []byte("{}\n"))
					}
				}
			}
			err := verifyNativeRepairDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			valid := state == "positive" || state == "finalized" || state == "cancelled"
			if (err == nil) != valid {
				t.Fatal("incorrect root recovery admission", state, err)
			}
		})
	}
}

func TestNativeRepairRecoveryExclusionRetainsOtherDebt(t *testing.T) {
	for _, state := range []string{"exact-target", "other-execution", "foreign-root-entry", "bad-target-preparation", "foreign-dispatcher", "unsafe-dispatcher", "update-dispatcher", "exact-dispatcher"} {
		t.Run(state, func(t *testing.T) {
			root, fixture := nativeRepairRootTerminalFixture(t)
			// This unknown effect is deliberately excluded only for the exact target;
			// the recovery controller must then independently refuse its uncertain state.
			fixture.raw(t, "unresolved.json", []byte("{}\n"))
			digest := fixture.digest
			switch state {
			case "other-execution":
				digest = strings.Repeat("e", 64)
			case "foreign-root-entry":
				if err := os.Mkdir(filepath.Join(root, ".pending-foreign"), 0700); err != nil {
					t.Fatal(err)
				}
			case "bad-target-preparation":
				if err := os.WriteFile(filepath.Join(root, "preparation-"+fixture.plan.PreparationSHA256, "plan.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			uid, gid := nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())
			err := verifyNativeRepairDebtExceptExecutionAt(t.Context(), root, uid, gid, digest, "")
			valid := state != "other-execution" && state != "foreign-root-entry" && state != "bad-target-preparation"
			if (err == nil) != valid {
				t.Fatal("incorrect target-specific debt exclusion", state, err)
			}
			if !valid {
				return
			}
			updateRoot := t.TempDir()
			if err := os.Chmod(updateRoot, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			gate := nativeRepairDebtGate(digest)
			switch state {
			case "foreign-dispatcher":
				gate = nativeRepairDebtGate(strings.Repeat("f", 64))
			case "update-dispatcher":
				gate = []byte(strings.ReplaceAll(string(gate), "native-repairs-v1", "native-updates-v1"))
			}
			if err := os.WriteFile(filepath.Join(updateRoot, "active-hook"), gate, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			if state == "unsafe-dispatcher" {
				if err := os.Chmod(filepath.Join(updateRoot, "active-hook"), 0777); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
			err = verifyNativeUpdateDebtForRepairRecoveryAt(t.Context(), updateRoot, uid, gid, digest)
			valid = state != "foreign-dispatcher" && state != "update-dispatcher" && state != "unsafe-dispatcher"
			if (err == nil) != valid {
				t.Fatal("incorrect exact recovery gate exclusion", state, err)
			}
			if err := verifyNativeUpdateDebtAt(t.Context(), updateRoot, uid, gid); err == nil {
				t.Fatal("ordinary reader acquired recovery gate exception")
			}
		})
	}
}
