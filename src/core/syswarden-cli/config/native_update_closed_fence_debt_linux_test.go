//go:build linux

package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Runtime debt admission consumes the same canonical execution envelope after
// both historical and cooperative sources have completed their native update.
// A source fence is independent of the older package's lifecycle contract.
func TestNativeUpdateDebtAcceptsClosedFencedExecutionAcrossSourceContracts(t *testing.T) {
	for _, source := range []struct{ contract, format string }{
		{"historical-4.10.4-deb-noop-upgrade-v1", "deb"},
		{"historical-4.10.4-rpm-manager-refresh-v1", "rpm"},
		{"source-and-candidate-bound-native-preservation-v1", "deb"},
		{"source-and-candidate-bound-native-preservation-v1", "rpm"},
	} {
		for _, mode := range []string{"active", "inactive"} {
			for _, name := range []string{"syswarden", "syswarden-base"} {
				t.Run(source.contract+"/"+source.format+"/"+mode+"/"+name, func(t *testing.T) {
					root, directory := nativeClosedFencedDebtFixture(t, source.contract, source.format, mode, name, nativeDebtHistoricalFence)
					raw, err := os.ReadFile(filepath.Join(directory, "execution-plan.json")) // #nosec G304 -- fixed synthetic record in a private test directory
					if err != nil {
						t.Fatal(err)
					}
					if !strings.HasPrefix(string(raw), `{"source_executable_fence":"`+nativeDebtHistoricalFence+`","schema":`) {
						t.Fatal("execution envelope no longer matches the producer's canonical field order")
					}
					if err := verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())); err != nil {
						t.Fatal("closed fenced native update blocks subsequent runtime admission", err)
					}
				})
			}
		}
	}
}

func nativeClosedFencedDebtFixture(t *testing.T, contract, format, mode, name, fence string) (string, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "native")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("a", 64)
	plan := nativeDebtExecution{SourceExecutableFence: fence, Schema: "syswarden-native-update-execution/v1", PreparationSHA256: sum, Mode: mode, PackageName: name, Format: format, SourceContract: contract, Original: json.RawMessage(`{}`), SourceArtifactSHA256: sum, CandidateArtifactSHA256: strings.Repeat("b", 64), CandidateCLISHA256: nativeDebtDigest([]byte(nativeDebtTestHelperBytes)), RuntimeActivationPending: true}
	return nativeDebtExecutionFixture(t, root, plan, true, true)
}

func TestNativeUpdateDebtRejectsIncompleteOrChangedFenceClosure(t *testing.T) {
	for _, name := range []string{"source-fence-intent.json", "source-fenced.json", "native-dispatch-intent.json"} {
		for _, mutation := range []string{"missing-file", "changed-bytes", "omitted-record"} {
			t.Run(name+"/"+mutation, func(t *testing.T) {
				root, directory := nativeClosedFencedDebtFixture(t, "historical-4.10.4-deb-noop-upgrade-v1", "deb", "inactive", "syswarden", nativeDebtHistoricalFence)
				switch mutation {
				case "missing-file":
					if err := os.Remove(filepath.Join(directory, name)); err != nil {
						t.Fatal(err)
					}
				case "changed-bytes":
					if err := os.WriteFile(filepath.Join(directory, name), []byte("{}\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "omitted-record":
					path := filepath.Join(directory, "terminal-closed.json")
					raw, err := os.ReadFile(path) // #nosec G304 -- fixed synthetic closure in a private test directory
					if err != nil {
						t.Fatal(err)
					}
					var closed nativeDebtClosure
					if err := json.Unmarshal(raw, &closed); err != nil {
						t.Fatal(err)
					}
					delete(closed.Records, name)
					raw, err = json.Marshal(closed)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())); err == nil {
					t.Fatal("incomplete or changed source fence admitted runtime activation")
				}
			})
		}
	}
}

func TestNativeUpdateDebtRejectsUnknownSourceFence(t *testing.T) {
	root, _ := nativeClosedFencedDebtFixture(t, "historical-4.10.4-deb-noop-upgrade-v1", "deb", "inactive", "syswarden", "unreviewed-source-fence")
	if err := verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())); err == nil {
		t.Fatal("unknown source fence admitted runtime activation")
	}
}

// These independent binaries must recognize exactly the same durable custody.
// A successful native update must not become unreadable at the next core start.
func TestNativeUpdateDebtContractConsumersRemainIdentical(t *testing.T) {
	for _, name := range []string{"native_update_debt_linux.go", "native_update_handoff_debt_linux.go", "native_update_fence_debt_linux.go", "native_repair_debt_linux.go", "native_repair_terminal_linux.go", "native_repair_public_origin_linux.go", "native_repair_public_origin_linux_test.go", "native_repair_deb_archive_linux.go", "native_repair_signed_origin_linux.go", "native_repair_signed_origin_linux_test.go", "native_release_signature.go", "release_trust_roots.json"} {
		t.Run(name, func(t *testing.T) {
			cli, err := os.ReadFile(name) // #nosec G304 -- fixed source contract filenames only
			if err != nil {
				t.Fatal(err)
			}
			core, err := os.ReadFile(filepath.Join("../../syswarden-core/config", name)) // #nosec G304 -- fixed peer consumer source contract filenames only
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(cli, core) {
				t.Fatal("CLI and core native debt readers diverged")
			}
		})
	}
}
