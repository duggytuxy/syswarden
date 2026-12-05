//go:build linux

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"syscall"
)

const nativeDebtHistoricalFence = "linux-local-executable-write-exclusion-and-mode-fence-v1"
const nativeDebtSourceRestoreAction = "restore-exact-source-execute-permissions-before-any-native-dispatch"

type nativeDebtFileIdentity struct {
	Device      uint64 `json:"device"`
	Inode       uint64 `json:"inode"`
	Mode        uint32 `json:"mode"`
	UID         uint32 `json:"uid"`
	GID         uint32 `json:"gid"`
	Links       uint64 `json:"links"`
	Size        int64  `json:"size"`
	ModifiedSec int64  `json:"modified_sec"`
	ModifiedNS  int64  `json:"modified_ns"`
	ChangedSec  int64  `json:"changed_sec"`
	ChangedNS   int64  `json:"changed_ns"`
}
type nativeDebtRuntimeFile struct {
	Identity nativeDebtFileIdentity `json:"identity"`
	SHA256   string                 `json:"sha256"`
}
type nativeDebtFenceProcess struct {
	PID        int                   `json:"pid"`
	ParentPID  int                   `json:"parent_pid"`
	Start      uint64                `json:"start"`
	Executable nativeDebtRuntimeFile `json:"executable"`
}
type nativeDebtFenceIntent struct {
	Schema          string                 `json:"schema"`
	ExecutionSHA256 string                 `json:"execution_sha256"`
	Coordinator     nativeDebtFenceProcess `json:"coordinator"`
	Fence           struct {
		Schema     string                `json:"schema"`
		Contract   string                `json:"contract"`
		Path       string                `json:"path"`
		Original   nativeDebtRuntimeFile `json:"original"`
		FencedMode uint32                `json:"fenced_mode"`
	} `json:"fence"`
}
type nativeDebtFenceReview struct {
	Schema          string                `json:"schema"`
	ExecutionSHA256 string                `json:"execution_sha256"`
	Action          string                `json:"action"`
	Observation     json.RawMessage       `json:"observation"`
	Executable      nativeDebtRuntimeFile `json:"executable"`
	Evidence        map[string]string     `json:"evidence"`
	Armed           json.RawMessage       `json:"armed,omitempty"`
}
type nativeDebtSourceRestored struct {
	Schema          string                `json:"schema"`
	ExecutionSHA256 string                `json:"execution_sha256"`
	ApprovalSHA256  string                `json:"approval_sha256"`
	Original        nativeDebtRuntimeFile `json:"original"`
	Restored        nativeDebtRuntimeFile `json:"restored"`
	Observation     json.RawMessage       `json:"observation"`
}
type nativeDebtSourceRestoreClosed struct {
	Schema          string            `json:"schema"`
	ExecutionSHA256 string            `json:"execution_sha256"`
	Action          string            `json:"action"`
	Records         map[string]string `json:"records"`
}

func nativeDebtSameSourceExceptChangeTime(actual, original nativeDebtRuntimeFile) bool {
	actual.Identity.ChangedSec = original.Identity.ChangedSec
	actual.Identity.ChangedNS = original.Identity.ChangedNS
	return actual == original
}

func verifyNativeDebtSourceRestored(root *os.Root, digest string, plan nativeDebtExecution, uid, gid uint32) error {
	if plan.SourceExecutableFence != nativeDebtHistoricalFence {
		return errors.New("native source restoration has no reviewed fence contract")
	}
	for _, name := range []string{"native-dispatch-intent.json", "native-started.json", "native-result.json", "native-output.log", "native-hook-pre-remove.json", "native-hook-pre-install.json", "native-hook-post-remove.json", "native-hook-post-install.json", "observed.json", "resources-closed.json", "terminal-closed.json", "native-handoff.sock"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errors.New("native source restoration cannot close attempted native execution or open transport")
		}
	}
	read := func(name string, value any) ([]byte, error) {
		raw, err := nativeDebtRead(root, name, uid, gid)
		if err == nil {
			err = nativeDebtJSON(raw, value)
		}
		return raw, err
	}
	var closed nativeDebtSourceRestoreClosed
	if _, err := read("source-restoration-closed.json", &closed); err != nil {
		return err
	}
	if closed.Schema != "syswarden-native-source-restoration-closed/v1" || closed.ExecutionSHA256 != digest || closed.Action != nativeDebtSourceRestoreAction {
		return errors.New("native source restoration closure differs from its execution")
	}
	required := map[string]bool{"execution-plan.json": true, "execution-approval.json": true, "source-fence-intent.json": true, "source-restoration-approval.json": true, "source-restored.json": true}
	for _, name := range []string{"source-fenced.json", "armed.json"} {
		if _, err := root.Lstat(name); err == nil {
			required[name] = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if len(closed.Records) != len(required) {
		return errors.New("native source restoration closure has incomplete or foreign evidence")
	}
	for name := range required {
		expected, ok := closed.Records[name]
		if !ok || !nativeDebtHex(expected) {
			return errors.New("native source restoration evidence digest is invalid")
		}
		raw, err := nativeDebtRead(root, name, uid, gid)
		if err != nil || nativeDebtDigest(raw) != expected {
			return errors.New("native source restoration evidence changed")
		}
	}
	if closed.Records["execution-plan.json"] != digest {
		return errors.New("native source restoration plan changed")
	}
	var approval struct {
		Schema          string `json:"schema"`
		ExecutionSHA256 string `json:"execution_sha256"`
		Purpose         string `json:"purpose"`
	}
	if _, err := read("execution-approval.json", &approval); err != nil {
		return err
	}
	if approval.Schema != "syswarden-native-update-approval/v1" || approval.ExecutionSHA256 != digest || approval.Purpose != "explicit-native-payload-execution" {
		return errors.New("native source restoration lacks original explicit execution approval")
	}
	var intent nativeDebtFenceIntent
	if _, err := read("source-fence-intent.json", &intent); err != nil {
		return err
	}
	original := intent.Fence.Original
	if intent.Schema != "syswarden-native-update-source-fence/v1" || intent.ExecutionSHA256 != digest || intent.Fence.Schema != "syswarden-native-executable-fence/v1" || intent.Fence.Contract != nativeDebtHistoricalFence || intent.Fence.Path != "opt/syswarden/bin/syswarden-cli" || !nativeDebtHex(original.SHA256) || original.Identity.UID != uid || original.Identity.GID != gid || original.Identity.Links != 1 || original.Identity.Device == 0 || original.Identity.Inode == 0 || original.Identity.Size <= 0 || original.Identity.Mode != syscall.S_IFREG|0750 && original.Identity.Mode != syscall.S_IFREG|0755 || intent.Fence.FencedMode != original.Identity.Mode&^0111 {
		return errors.New("native source restoration original executable intent is invalid")
	}
	if intent.Coordinator.PID <= 1 || intent.Coordinator.ParentPID <= 0 || intent.Coordinator.Start == 0 || intent.Coordinator.Executable.SHA256 != plan.CandidateCLISHA256 {
		return errors.New("native source restoration lacks its candidate coordinator")
	}
	var review nativeDebtFenceReview
	if _, err := read("source-restoration-approval.json", &review); err != nil {
		return err
	}
	if review.Schema != "syswarden-native-source-restoration-review/v1" || review.ExecutionSHA256 != digest || review.Action != nativeDebtSourceRestoreAction || review.Executable != original || !bytes.Equal(review.Observation, plan.Original) || len(review.Evidence) != len(required)-2 {
		return errors.New("native source restoration approval differs from original state")
	}
	for name := range required {
		if name != "source-restoration-approval.json" && name != "source-restored.json" && review.Evidence[name] != closed.Records[name] {
			return errors.New("native source restoration approval does not bind original custody")
		}
	}
	if required["armed.json"] {
		raw, err := nativeDebtRead(root, "armed.json", uid, gid)
		if err != nil || !bytes.Equal(append(append([]byte(nil), review.Armed...), '\n'), raw) {
			return errors.New("native source restoration armed resource approval differs")
		}
	} else if len(review.Armed) != 0 {
		return errors.New("native source restoration adopts unrecorded armed resources")
	}
	if required["source-fenced.json"] {
		var fenced struct {
			Schema          string                `json:"schema"`
			ExecutionSHA256 string                `json:"execution_sha256"`
			IntentSHA256    string                `json:"intent_sha256"`
			Executable      nativeDebtRuntimeFile `json:"executable"`
		}
		if _, err := read("source-fenced.json", &fenced); err != nil {
			return err
		}
		actual := fenced.Executable
		if actual.Identity.Mode != intent.Fence.FencedMode {
			return errors.New("native source fence permission witness changed")
		}
		actual.Identity.Mode = original.Identity.Mode
		if fenced.Schema != "syswarden-native-update-source-fenced/v1" || fenced.ExecutionSHA256 != digest || fenced.IntentSHA256 != closed.Records["source-fence-intent.json"] || !nativeDebtSameSourceExceptChangeTime(actual, original) {
			return errors.New("native source fence witness differs from original inode")
		}
	}
	var restored nativeDebtSourceRestored
	if _, err := read("source-restored.json", &restored); err != nil {
		return err
	}
	if restored.Schema != "syswarden-native-source-restored/v1" || restored.ExecutionSHA256 != digest || restored.ApprovalSHA256 != closed.Records["source-restoration-approval.json"] || restored.Original != original || !nativeDebtSameSourceExceptChangeTime(restored.Restored, original) || !bytes.Equal(restored.Observation, plan.Original) {
		return errors.New("native source restoration has no exact original state witness")
	}
	return nil
}

type nativeDebtFenceArmed struct {
	Schema          string                 `json:"schema"`
	ExecutionSHA256 string                 `json:"execution_sha256"`
	ApprovalSHA256  string                 `json:"approval_sha256"`
	Coordinator     nativeDebtFenceProcess `json:"coordinator"`
	Helper          nativeDebtRuntimeFile  `json:"helper"`
	Dispatcher      json.RawMessage        `json:"dispatcher"`
	Socket          json.RawMessage        `json:"socket"`
}
type nativeDebtFenced struct {
	Schema          string                `json:"schema"`
	ExecutionSHA256 string                `json:"execution_sha256"`
	IntentSHA256    string                `json:"intent_sha256"`
	Executable      nativeDebtRuntimeFile `json:"executable"`
}
type nativeDebtDispatchIntent struct {
	Schema          string `json:"schema"`
	ExecutionSHA256 string `json:"execution_sha256"`
	ArmedSHA256     string `json:"armed_sha256"`
}

// Terminal hashes retain bytes; their typed bindings also have to establish
// the original coordinator, exact source fence and approved native dispatch.
func verifyNativeDebtCompletedFence(root *os.Root, digest string, plan nativeDebtExecution, records map[string]string, uid, gid uint32) error {
	read := func(name string, value any) error {
		raw, err := nativeDebtRead(root, name, uid, gid)
		if err != nil {
			return err
		}
		return nativeDebtJSON(raw, value)
	}
	var armed nativeDebtFenceArmed
	if err := read("armed.json", &armed); err != nil {
		return err
	}
	if armed.Schema != "syswarden-native-update-handoff/v1" || armed.ExecutionSHA256 != digest || !nativeDebtHex(armed.ApprovalSHA256) || armed.ApprovalSHA256 != records["execution-approval.json"] || armed.Coordinator.PID <= 1 || armed.Coordinator.Start == 0 || armed.Helper.SHA256 != plan.CandidateCLISHA256 {
		return errors.New("native completed fence armed evidence differs from its execution")
	}
	var approval struct {
		Schema          string `json:"schema"`
		ExecutionSHA256 string `json:"execution_sha256"`
		Purpose         string `json:"purpose"`
	}
	if err := read("execution-approval.json", &approval); err != nil {
		return err
	}
	if approval.Schema != "syswarden-native-update-approval/v1" || approval.ExecutionSHA256 != digest || approval.Purpose != "explicit-native-payload-execution" {
		return errors.New("native completed fence lacks original explicit execution approval")
	}
	var intent nativeDebtFenceIntent
	var fenced nativeDebtFenced
	var dispatch nativeDebtDispatchIntent
	if err := read("source-fence-intent.json", &intent); err != nil {
		return err
	}
	if err := read("source-fenced.json", &fenced); err != nil {
		return err
	}
	if err := read("native-dispatch-intent.json", &dispatch); err != nil {
		return err
	}
	actual := fenced.Executable
	if actual.Identity.Mode != intent.Fence.FencedMode {
		return errors.New("native completed source fence mode differs")
	}
	actual.Identity.Mode = intent.Fence.Original.Identity.Mode
	if plan.SourceExecutableFence != nativeDebtHistoricalFence || intent.Schema != "syswarden-native-update-source-fence/v1" || intent.ExecutionSHA256 != digest || intent.Coordinator != armed.Coordinator || intent.Fence.Schema != "syswarden-native-executable-fence/v1" || intent.Fence.Contract != nativeDebtHistoricalFence || intent.Fence.Path != "opt/syswarden/bin/syswarden-cli" || intent.Fence.FencedMode != intent.Fence.Original.Identity.Mode&^0111 || fenced.Schema != "syswarden-native-update-source-fenced/v1" || fenced.ExecutionSHA256 != digest || fenced.IntentSHA256 != records["source-fence-intent.json"] || !nativeDebtSameSourceExceptChangeTime(actual, intent.Fence.Original) || dispatch != (nativeDebtDispatchIntent{"syswarden-native-dispatch-intent/v1", digest, records["armed.json"]}) {
		return errors.New("native completed source fence custody differs")
	}
	return nil
}
