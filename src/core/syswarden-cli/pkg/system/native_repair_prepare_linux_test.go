//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"syswarden-cli/config"
)

func nativeRepairPreparationFixture() nativeRepairPreparation {
	execution := nativeRepairContractFixture()
	return nativeRepairPreparation{Schema: "syswarden-native-repair-preparation/v1", Operation: nativeRepairOperation, Source: execution.Source, Registration: execution.Registration, NativeManager: execution.NativeManager, PreparedAtUnix: 1700000000, ExpiresAtUnix: 1700003600, ActivationAuthorityUnchanged: true}
}

func TestNativeRepairPreparationBoundsIndependentReview(t *testing.T) {
	for _, state := range []string{"first-second", "last-second", "expired", "clock-backward", "unbounded", "invalid-time", "update-schema", "activation-changed", "half-configured", "changed-manager", "missing-origin"} {
		t.Run(state, func(t *testing.T) {
			plan := nativeRepairPreparationFixture()
			now := plan.PreparedAtUnix
			switch state {
			case "last-second":
				now = plan.ExpiresAtUnix - 1
			case "expired":
				now = plan.ExpiresAtUnix
			case "clock-backward":
				now--
			case "unbounded":
				plan.ExpiresAtUnix++
			case "invalid-time":
				plan.PreparedAtUnix = 0
			case "update-schema":
				plan.Schema = "syswarden-native-update-preparation/v1"
			case "activation-changed":
				plan.ActivationAuthorityUnchanged = false
			case "half-configured":
				plan.Registration.State = "half-configured"
			case "changed-manager":
				plan.NativeManager.Identity.Links = 2
			case "missing-origin":
				plan.Source.Origin.TerminalClosureSHA256 = ""
			}
			if err := nativeRepairReviewCurrent(plan, time.Unix(now, 0)); (err == nil) != (state == "first-second" || state == "last-second") {
				t.Fatal("incorrect review validity", state, err)
			}
		})
	}
	plan := nativeRepairPreparationFixture()
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		t.Fatal(err)
	}
	digest := apkTransitionDigest(raw)
	execution, err := nativeRepairExecutionFor(plan, digest)
	if err != nil {
		t.Fatal(err)
	}
	if execution.PreparationSHA256 != digest || execution.Source.Tool != plan.Source.Tool || execution.NativeManager != plan.NativeManager || execution.Registration != plan.Registration || !execution.ActivationAuthorityUnchanged {
		t.Fatal("execution lost original review bindings")
	}
	if err := validateNativeRepairExecution(execution); err != nil {
		t.Fatal(err)
	}
	if _, err := nativeRepairExecutionFor(plan, strings.Repeat("A", 64)); err == nil {
		t.Fatal("noncanonical preparation identity accepted")
	}
}

func TestNativeRepairPreparationReadReauthenticatesOriginalCustody(t *testing.T) {
	for _, state := range []string{"exact", "receipt-v2", "receipt-v2-without-policy", "unhydrated", "different-archive", "authentication-error", "changed-record", "replaced-record", "changed-directory", "cancel-during-auth", "nil-auth", "wrong-digest", "noncanonical"} {
		t.Run(state, func(t *testing.T) {
			plan := nativeRepairPreparationFixture()
			if state == "receipt-v2" || state == "receipt-v2-without-policy" {
				plan.Schema = config.DEBRepairReceiptPreparationSchema
				archive := &plan.Source.Origin.Artifact.Archive
				archive.Scripts = append(archive.Scripts[:1:1], archive.Scripts[2:]...)
				archive.debPostInvoke = true
				wire, err := nativeDEBRemovalFinishPolicy(plan.Source.Tool.Executable.SHA256)
				if err != nil {
					t.Fatal(err)
				}
				policy := nativeUpdateMember{
					Path: nativeRemovalAdmissionPath, Kind: "file", Mode: 0644,
					Size: int64(len(wire)), SHA256: apkTransitionDigest([]byte(wire)),
				}
				archive.Members = append([]nativeUpdateMember{policy}, archive.Members...)
				if state == "receipt-v2" {
					plan.Source.DEBRemovalPolicy = wire
				}
			}
			raw, err := apkExecutionJSON(plan)
			if err != nil {
				t.Fatal(err)
			}
			var plain nativeRepairPreparation
			if err := decodeAPKTransitionJSON(raw, &plain); err != nil {
				t.Fatal(err)
			}
			if err := validateNativeRepairPreparation(plain); err == nil {
				t.Fatal("serialized record acquired signed provenance")
			}
			if state == "noncanonical" {
				raw = append([]byte(" "), raw...)
			}
			path := t.TempDir()
			if err := os.Chmod(path, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			filename := filepath.Join(path, "plan.json")
			if err := os.WriteFile(filename, raw, 0600); err != nil {
				t.Fatal(err)
			}
			directory, err := openExistingPinnedServiceDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := closeAPKExecutionDirectory(directory); err != nil {
					t.Error(err)
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			authenticate := func(context.Context, nativeRepairOrigin) (nativeRepairOrigin, error) {
				value := plan.Source.Origin
				switch state {
				case "unhydrated":
					value = plain.Source.Origin
				case "different-archive":
					value.Artifact.Artifact.SHA256 = strings.Repeat("e", 64)
				case "authentication-error":
					return nativeRepairOrigin{}, errors.New("original signature refused")
				case "changed-record":
					if err := os.WriteFile(filename, append(raw, '\n'), 0600); err != nil {
						t.Fatal(err)
					}
				case "replaced-record":
					if err := os.Rename(filename, filename+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filename, raw, 0600); err != nil {
						t.Fatal(err)
					}
				case "changed-directory":
					if err := os.Chmod(path, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
						t.Fatal(err)
					}
				case "cancel-during-auth":
					cancel()
				}
				return value, nil
			}
			if state == "nil-auth" {
				authenticate = nil
			}
			digest := apkTransitionDigest(raw)
			if state == "wrong-digest" {
				digest = strings.Repeat("f", 64)
			}
			actual, err := readNativeRepairPreparationWithOrigin(ctx, directory, digest, authenticate)
			expectValid := state == "exact" || state == "receipt-v2"
			if (err == nil) != expectValid {
				t.Fatal("incorrect preparation read", state, err)
			}
			if expectValid {
				execution, err := nativeRepairExecutionFor(actual, digest)
				expected := "syswarden-native-repair-execution/v1"
				if state == "receipt-v2" {
					expected = config.DEBRepairReceiptExecutionSchema
				}
				if err != nil || execution.Schema != expected {
					t.Fatalf("read produced execution schema %q, want %q: %v", execution.Schema, expected, err)
				}
			}
			if expectValid && actual.Source.Origin.Artifact.Archive.identity != plan.Source.Origin.Artifact.Archive.identity {
				t.Fatal("authenticated identity was not restored")
			}
			if state == "cancel-during-auth" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled read continued", err)
			}
		})
	}
}
