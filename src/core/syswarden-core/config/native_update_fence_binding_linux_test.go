//go:build linux

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func nativeDebtWriteCompletedFenceFixture(t *testing.T, directory, digest string, plan nativeDebtExecution, records map[string]string) {
	t.Helper()
	write := func(name string, value any) {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Join(directory, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
		records[name] = nativeDebtDigest(raw)
	}
	original := nativeDebtRuntimeFile{Identity: nativeDebtFileIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFREG | 0755, UID: nativeDebtFixtureOwner(t, os.Geteuid()), GID: nativeDebtFixtureOwner(t, os.Getegid()), Links: 1, Size: 100, ChangedSec: 10}, SHA256: plan.SourceArtifactSHA256}
	var armed nativeRepairDebtArmed
	raw, err := os.ReadFile(filepath.Join(directory, "armed.json")) // #nosec G304 -- Fixed private synthetic record.
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &armed); err != nil {
		t.Fatal(err)
	}
	intent := nativeDebtFenceIntent{Schema: "syswarden-native-update-source-fence/v1", ExecutionSHA256: digest, Coordinator: armed.Coordinator}
	intent.Fence.Schema = "syswarden-native-executable-fence/v1"
	intent.Fence.Contract = nativeDebtHistoricalFence
	intent.Fence.Path = "opt/syswarden/bin/syswarden-cli"
	intent.Fence.Original = original
	intent.Fence.FencedMode = original.Identity.Mode &^ 0111
	write("source-fence-intent.json", intent)
	fenced := original
	fenced.Identity.Mode = intent.Fence.FencedMode
	fenced.Identity.ChangedSec++
	write("source-fenced.json", nativeDebtFenced{"syswarden-native-update-source-fenced/v1", digest, records["source-fence-intent.json"], fenced})
	write("native-dispatch-intent.json", nativeDebtDispatchIntent{"syswarden-native-dispatch-intent/v1", digest, records["armed.json"]})
}

func TestNativeUpdateDebtRejectsRehashedFenceBindingChanges(t *testing.T) {
	for _, kind := range []string{"coordinator", "source-path", "source-contract", "source-schema", "source-inode", "fenced-inode", "fenced-bytes", "fenced-mode", "intent-binding", "dispatch-binding", "dispatch-execution", "armed-helper", "armed-approval", "approval-purpose"} {
		t.Run(kind, func(t *testing.T) {
			root, directory := nativeClosedFencedDebtFixture(t, "historical-4.10.4-deb-noop-upgrade-v1", "deb", "inactive", "syswarden", nativeDebtHistoricalFence)
			read := func(name string, value any) {
				raw, err := os.ReadFile(filepath.Join(directory, name)) // #nosec G304 -- fixed private synthetic record names below
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(raw, value); err != nil {
					t.Fatal(err)
				}
			}
			var closed nativeDebtClosure
			read("terminal-closed.json", &closed)
			write := func(name string, value any) {
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				raw = append(raw, '\n')
				if err := os.WriteFile(filepath.Join(directory, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
				closed.Records[name] = nativeDebtDigest(raw)
			}
			switch kind {
			case "coordinator", "source-path", "source-contract", "source-schema", "source-inode":
				var value nativeDebtFenceIntent
				read("source-fence-intent.json", &value)
				switch kind {
				case "coordinator":
					value.Coordinator.PID++
				case "source-path":
					value.Fence.Path = "opt/syswarden/bin/syswarden-core"
				case "source-contract":
					value.Fence.Contract = "unreviewed-fence"
				case "source-schema":
					value.Fence.Schema = "unreviewed-schema"
				case "source-inode":
					value.Fence.Original.Identity.Inode++
				}
				write("source-fence-intent.json", value)
				// Rebind the descendant's digest so refusal must inspect the changed
				// source/coordinator meaning rather than merely notice a stale hash.
				var fenced nativeDebtFenced
				read("source-fenced.json", &fenced)
				fenced.IntentSHA256 = closed.Records["source-fence-intent.json"]
				write("source-fenced.json", fenced)
			case "fenced-inode", "fenced-bytes", "fenced-mode", "intent-binding":
				var value nativeDebtFenced
				read("source-fenced.json", &value)
				switch kind {
				case "fenced-inode":
					value.Executable.Identity.Inode++
				case "fenced-bytes":
					value.Executable.SHA256 = strings.Repeat("d", 64)
				case "fenced-mode":
					value.Executable.Identity.Mode |= 0100
				case "intent-binding":
					value.IntentSHA256 = strings.Repeat("d", 64)
				}
				write("source-fenced.json", value)
			case "dispatch-binding", "dispatch-execution":
				var value nativeDebtDispatchIntent
				read("native-dispatch-intent.json", &value)
				if kind == "dispatch-binding" {
					value.ArmedSHA256 = strings.Repeat("d", 64)
				} else {
					value.ExecutionSHA256 = strings.Repeat("d", 64)
				}
				write("native-dispatch-intent.json", value)
			case "armed-helper", "armed-approval":
				var value nativeDebtFenceArmed
				read("armed.json", &value)
				if kind == "armed-helper" {
					value.Helper.SHA256 = strings.Repeat("d", 64)
				} else {
					value.ApprovalSHA256 = strings.Repeat("d", 64)
				}
				write("armed.json", value)
				var dispatch nativeDebtDispatchIntent
				read("native-dispatch-intent.json", &dispatch)
				dispatch.ArmedSHA256 = closed.Records["armed.json"]
				write("native-dispatch-intent.json", dispatch)
			case "approval-purpose":
				var value struct {
					Schema          string `json:"schema"`
					ExecutionSHA256 string `json:"execution_sha256"`
					Purpose         string `json:"purpose"`
				}
				read("execution-approval.json", &value)
				value.Purpose = "unreviewed-execution"
				write("execution-approval.json", value)
				var armed nativeDebtFenceArmed
				read("armed.json", &armed)
				armed.ApprovalSHA256 = closed.Records["execution-approval.json"]
				write("armed.json", armed)
				var dispatch nativeDebtDispatchIntent
				read("native-dispatch-intent.json", &dispatch)
				dispatch.ArmedSHA256 = closed.Records["armed.json"]
				write("native-dispatch-intent.json", dispatch)
			}
			// The complete envelope has fresh, matching hashes for every changed
			// record. Only the independently interpreted custody relationships fail.
			raw, err := json.Marshal(closed)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "terminal-closed.json"), append(raw, '\n'), 0600); err != nil {
				t.Fatal(err)
			}
			err = verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			if err == nil || !strings.Contains(err.Error(), "native completed") {
				t.Fatal("rehashed evidence did not reach and fail its semantic custody check", err)
			}
		})
	}
}
