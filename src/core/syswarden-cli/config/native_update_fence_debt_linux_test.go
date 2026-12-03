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

func nativeRestoredDebtFixture(t *testing.T, kind string) (string, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "custody")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("a", 64)
	plan := nativeDebtExecution{SourceExecutableFence: nativeDebtHistoricalFence, Schema: "syswarden-native-update-execution/v1", PreparationSHA256: sum, Mode: "inactive", PackageName: "syswarden", Format: "deb", SourceContract: "historical-4.10.4-deb-noop-upgrade-v1", Original: json.RawMessage(`{"preserved":true}`), SourceArtifactSHA256: sum, CandidateArtifactSHA256: strings.Repeat("b", 64), CandidateCLISHA256: strings.Repeat("c", 64), RuntimeActivationPending: true}
	switch kind {
	case "restored-post-invoke-with-fence":
		plan.SourceContract = "source-and-candidate-bound-native-preservation-deb-post-invoke-v1"
	case "restored-mismatched-format":
		plan.Format = "rpm"
	}
	encode := func(value any) []byte {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	raw := encode(plan)
	digest := nativeDebtDigest(raw)
	directory := filepath.Join(root, "execution-"+digest)
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	records := map[string]string{}
	write := func(name string, value any) {
		raw := encode(value)
		if err := os.WriteFile(filepath.Join(directory, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
		records[name] = nativeDebtDigest(raw)
	}
	write("execution-plan.json", plan)
	write("execution-approval.json", struct {
		Schema          string `json:"schema"`
		ExecutionSHA256 string `json:"execution_sha256"`
		Purpose         string `json:"purpose"`
	}{"syswarden-native-update-approval/v1", digest, "explicit-native-payload-execution"})
	original := nativeDebtRuntimeFile{nativeDebtFileIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFREG | 0750, UID: nativeDebtFixtureOwner(t, os.Geteuid()), GID: nativeDebtFixtureOwner(t, os.Getegid()), Links: 1, Size: 100, ChangedSec: 10}, sum}
	intent := nativeDebtFenceIntent{Schema: "syswarden-native-update-source-fence/v1", ExecutionSHA256: digest, Coordinator: nativeDebtFenceProcess{PID: 23, ParentPID: 12, Start: 42, Executable: nativeDebtRuntimeFile{SHA256: plan.CandidateCLISHA256}}}
	intent.Fence.Schema = "syswarden-native-executable-fence/v1"
	intent.Fence.Contract = nativeDebtHistoricalFence
	intent.Fence.Path = "opt/syswarden/bin/syswarden-cli"
	intent.Fence.Original = original
	intent.Fence.FencedMode = original.Identity.Mode &^ 0111
	switch kind {
	case "wrong-original-owner":
		intent.Fence.Original.Identity.UID++
	case "hardlinked-source":
		intent.Fence.Original.Identity.Links = 2
	case "wrong-source-mode":
		intent.Fence.Original.Identity.Mode = syscall.S_IFREG | 0777
	case "wrong-fence-mode":
		intent.Fence.FencedMode = syscall.S_IFREG | 0600
	case "wrong-coordinator":
		intent.Coordinator.Executable.SHA256 = sum
	case "wrong-path":
		intent.Fence.Path = "opt/syswarden/bin/syswarden-core"
	}
	write("source-fence-intent.json", intent)
	if kind != "intent-only" {
		fenced := original
		fenced.Identity.Mode &^= 0111
		fenced.Identity.ChangedSec++
		if kind == "wrong-fenced-inode" {
			fenced.Identity.Inode++
		}
		write("source-fenced.json", struct {
			Schema          string                `json:"schema"`
			ExecutionSHA256 string                `json:"execution_sha256"`
			IntentSHA256    string                `json:"intent_sha256"`
			Executable      nativeDebtRuntimeFile `json:"executable"`
		}{"syswarden-native-update-source-fenced/v1", digest, records["source-fence-intent.json"], fenced})
	}
	evidence := map[string]string{}
	for name, sum := range records {
		evidence[name] = sum
	}
	review := nativeDebtFenceReview{Schema: "syswarden-native-source-restoration-review/v1", ExecutionSHA256: digest, Action: nativeDebtSourceRestoreAction, Observation: plan.Original, Executable: original, Evidence: evidence}
	switch kind {
	case "wrong-action":
		review.Action = "ignore-native-failure"
	case "changed-admin-state":
		review.Observation = json.RawMessage(`{"preserved":false}`)
	case "missing-evidence":
		delete(review.Evidence, "source-fence-intent.json")
	}
	write("source-restoration-approval.json", review)
	restored := original
	restored.Identity.ChangedSec += 2
	switch kind {
	case "wrong-restored-inode":
		restored.Identity.Inode++
	case "wrong-restored-bytes":
		restored.SHA256 = strings.Repeat("d", 64)
	case "wrong-restored-mode":
		restored.Identity.Mode &^= 0111
	}
	result := nativeDebtSourceRestored{"syswarden-native-source-restored/v1", digest, records["source-restoration-approval.json"], original, restored, plan.Original}
	write("source-restored.json", result)
	closure := nativeDebtSourceRestoreClosed{"syswarden-native-source-restoration-closed/v1", digest, nativeDebtSourceRestoreAction, records}
	if err := os.WriteFile(filepath.Join(directory, "source-restoration-closed.json"), encode(closure), 0600); err != nil {
		t.Fatal(err)
	}
	if kind == "dispatched" || kind == "native-started" || kind == "native-completed" {
		name := map[string]string{"dispatched": "native-dispatch-intent.json", "native-started": "native-started.json", "native-completed": "native-result.json"}[kind]
		if err := os.WriteFile(filepath.Join(directory, name), []byte("{}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root, directory
}

func TestNativeUpdateDebtSourceRestorationRequiresUnattemptedExactOriginal(t *testing.T) {
	for _, kind := range []string{"fenced", "intent-only", "restored-post-invoke-with-fence", "restored-mismatched-format", "wrong-original-owner", "hardlinked-source", "wrong-source-mode", "wrong-fence-mode", "wrong-coordinator", "wrong-path", "wrong-fenced-inode", "wrong-action", "changed-admin-state", "missing-evidence", "wrong-restored-inode", "wrong-restored-bytes", "wrong-restored-mode", "dispatched", "native-started", "native-completed"} {
		t.Run(kind, func(t *testing.T) {
			root, _ := nativeRestoredDebtFixture(t, kind)
			err := verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			if (err == nil) != (kind == "fenced" || kind == "intent-only") {
				t.Fatalf("source restoration admission: %v", err)
			}
		})
	}
}
