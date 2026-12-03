//go:build linux

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
)

type apkDebtFenceIntent struct {
	Schema          string                 `json:"schema"`
	ExecutionSHA256 string                 `json:"execution_sha256"`
	HandoffSHA256   string                 `json:"handoff_sha256"`
	Coordinator     nativeDebtFenceProcess `json:"coordinator"`
	Fence           struct {
		Schema     string                `json:"schema"`
		Contract   string                `json:"contract"`
		Path       string                `json:"path"`
		Original   nativeDebtRuntimeFile `json:"original"`
		FencedMode uint32                `json:"fenced_mode"`
	} `json:"fence"`
}
type apkDebtFenced struct {
	Schema          string                `json:"schema"`
	ExecutionSHA256 string                `json:"execution_sha256"`
	IntentSHA256    string                `json:"intent_sha256"`
	Executable      nativeDebtRuntimeFile `json:"executable"`
}
type apkDebtOriginalEntry struct {
	Path     string                 `json:"path"`
	Identity nativeDebtFileIdentity `json:"identity"`
	SHA256   string                 `json:"sha256"`
}
type apkDebtOriginalPayload struct {
	Schema        string                 `json:"schema"`
	Purpose       string                 `json:"purpose"`
	Parents       []apkDebtOriginalEntry `json:"parents"`
	Files         []apkDebtOriginalEntry `json:"files"`
	PayloadSHA256 string                 `json:"payload_sha256"`
}

func apkDebtOriginal(plan apkDebtExecutionPlan) (nativeDebtRuntimeFile, error) {
	var empty nativeDebtRuntimeFile
	var payload apkDebtOriginalPayload
	if nativeDebtJSON(append(bytes.Clone(plan.OriginalPayload), '\n'), &payload) != nil || nativeDebtDigest(append(bytes.Clone(plan.OriginalPayload), '\n')) != plan.OriginalPayloadSHA256 || payload.Schema != "syswarden-apk-original-runtime/v1" || payload.Purpose != "retained-original-runtime-evidence-only" || !nativeDebtHex(payload.PayloadSHA256) || len(payload.Files) != 4 || len(payload.Parents) != 4 {
		return empty, errors.New("APK original runtime proposal is invalid")
	}
	found := map[string]bool{}
	for _, entry := range payload.Files {
		mode := uint32(syscall.S_IFREG | 0750)
		if entry.Path == "signatures.json" {
			mode = syscall.S_IFREG | 0640
		}
		if !slices.Contains([]string{"bin/syswarden-cli", "bin/syswarden-core", "bin/syswarden-tui", "signatures.json"}, entry.Path) || found[entry.Path] || !nativeDebtHex(entry.SHA256) || entry.Identity.Mode != mode || entry.Identity.UID != 0 || entry.Identity.GID != 0 || entry.Identity.Links != 1 {
			return empty, errors.New("APK original runtime membership or metadata is invalid")
		}
		found[entry.Path] = true
		if entry.Path == "bin/syswarden-cli" {
			empty = nativeDebtRuntimeFile{entry.Identity, entry.SHA256}
		}
	}
	if empty.SHA256 == "" {
		return empty, errors.New("APK original CLI evidence is absent")
	}
	return empty, nil
}
func verifyAPKDebtFenceIntent(r *apkDebtReader, digest string, plan apkDebtExecutionPlan, handoff apkDebtNativeHandoffRecord) (apkDebtFenceIntent, error) {
	var intent apkDebtFenceIntent
	original, err := apkDebtOriginal(plan)
	if err != nil {
		return intent, err
	}
	if err := r.decode("source-fence-intent.json", &intent); err != nil {
		return intent, err
	}
	if plan.SourceExecutableFence != nativeDebtHistoricalFence || intent.Schema != "syswarden-apk-source-fence-intent/v1" || intent.ExecutionSHA256 != digest || intent.HandoffSHA256 != r.digest("native-handoff.json") || intent.Coordinator != handoff.Coordinator || intent.Fence.Schema != "syswarden-native-executable-fence/v1" || intent.Fence.Contract != nativeDebtHistoricalFence || intent.Fence.Path != "opt/syswarden/bin/syswarden-cli" || intent.Fence.Original != original || intent.Fence.FencedMode != original.Identity.Mode&^0111 {
		return intent, errors.New("APK executable fence differs from original approved custody")
	}
	return intent, nil
}
func verifyAPKDebtFence(r *apkDebtReader, digest string, plan apkDebtExecutionPlan, handoff apkDebtNativeHandoffRecord, completed apkDebtExecutionEvent) error {
	if plan.SourceExecutableFence == "" {
		if completed.SourceFenceSHA256 != "" || !r.absent("source-fence-intent.json") || !r.absent("source-fenced.json") {
			return errors.New("ordinary APK execution contains unexpected historical fence evidence")
		}
		return nil
	}
	intent, err := verifyAPKDebtFenceIntent(r, digest, plan, handoff)
	if err != nil {
		return err
	}
	var fenced apkDebtFenced
	if err := r.decode("source-fenced.json", &fenced); err != nil {
		return err
	}
	if fenced.Schema != "syswarden-apk-source-fenced/v1" || fenced.ExecutionSHA256 != digest || fenced.IntentSHA256 != r.digest("source-fence-intent.json") || completed.SourceFenceSHA256 != r.digest("source-fenced.json") || fenced.Executable.Identity.Mode != intent.Fence.FencedMode {
		return errors.New("APK original source fence lacks its positive witness")
	}
	normalized := fenced.Executable
	normalized.Identity.Mode = intent.Fence.Original.Identity.Mode
	if !nativeDebtSameSourceExceptChangeTime(normalized, intent.Fence.Original) {
		return errors.New("APK source fence changed unrelated original evidence")
	}
	return nil
}

var apkDebtRecoveryEvidenceNames = strings.Fields("execution-plan.json execution-approval.json armed.json native-started.json observed.json completed.json resources-closed.json post-attestation.json native-handoff.json native-result.json native-output.txt native-child.json native-hook-pre-commit.json native-hook-pre-upgrade.json native-hook-post-upgrade.json native-hook-post-commit.json native-post-commit-database.txt")

func verifyAPKDebtRecovery(r *apkDebtReader, digest string, plan apkDebtExecutionPlan) (string, error) {
	name, other := "inactive-recovery-approval.json", "active-recovery-approval.json"
	schema, action := "syswarden-apk-inactive-recovery/v1", "finalize-witnessed-inactive-result-without-native-replay"
	if plan.RuntimeActivationPending {
		name, other = other, name
		schema = "syswarden-apk-active-recovery/v1"
		action = "finalize-witnessed-active-payload-result-with-runtime-activation-pending"
	}
	if !r.absent(other) {
		return "", errors.New("APK recovery contains a different lifecycle mode")
	}
	if r.absent(name) {
		return "", nil
	}
	var review apkDebtInactiveRecoveryReview
	if err := r.decode(name, &review); err != nil {
		return "", err
	}
	evidenceNames := apkDebtRecoveryEvidenceNames
	if plan.RecoveryPreCommitRequired {
		evidenceNames = append(slices.Clone(evidenceNames), "original-runtime.json")
	}
	if review.Schema != schema || review.ExecutionSHA256 != digest || review.PreparationSHA256 != plan.PreparationSHA256 || review.EffectSHA256 != plan.EffectPlanSHA256 || review.Action != action || len(review.Evidence) != len(evidenceNames) {
		return "", errors.New("APK recovery approval has a different action or original proposal")
	}
	for _, name := range evidenceNames {
		raw, err := r.read(name)
		if err != nil || review.Evidence[name] != nativeDebtDigest(raw) {
			return "", errors.New("APK recovery approved evidence changed")
		}
	}
	return r.digest(name), nil
}

const apkDebtRestoreAction = "restore-exact-original-apk-source-before-any-native-dispatch"

type apkDebtRestorationReview struct {
	Schema             string                            `json:"schema"`
	ExecutionSHA256    string                            `json:"execution_sha256"`
	PreparationSHA256  string                            `json:"preparation_sha256"`
	Action             string                            `json:"action"`
	Original           nativeDebtRuntimeFile             `json:"original"`
	Evidence           map[string]string                 `json:"evidence"`
	EvidenceIdentities map[string]nativeDebtFileIdentity `json:"evidence_identities,omitempty"`
}
type apkDebtRestored struct {
	Schema          string                `json:"schema"`
	ExecutionSHA256 string                `json:"execution_sha256"`
	ApprovalSHA256  string                `json:"approval_sha256"`
	Original        nativeDebtRuntimeFile `json:"original"`
	Restored        nativeDebtRuntimeFile `json:"restored"`
}

// Executable backup evidence is streamed from an exact retained descriptor. It
// is never loaded as code, and no write descriptor or native manager is opened.
func apkDebtHashBackup(root *os.Root, name string, mode os.FileMode, uid, gid uint32) (string, os.FileInfo, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return "", nil, err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm() != mode || st.Uid != uid || st.Gid != gid || st.Nlink != 1 || st.Size <= 0 || st.Size > 128<<20 {
		return "", nil, errors.New("APK backup evidence metadata is unsafe")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, st.Size+1))
	after, e := f.Stat()
	named, ne := root.Lstat(name)
	if err != nil || e != nil || ne != nil || n != st.Size || !nativeDebtSameStat(before, after) || !nativeDebtSameStat(before, named) {
		return "", nil, errors.New("APK backup evidence changed during read")
	}
	return hex.EncodeToString(h.Sum(nil)), before, nil
}
func verifyAPKDebtRestoration(r *apkDebtReader, digest string, plan apkDebtExecutionPlan) error {
	if plan.SourceExecutableFence != nativeDebtHistoricalFence {
		return errors.New("APK source restoration has no original historical fence")
	}
	names, err := apkDebtNames(r.root, 64)
	if err != nil {
		return err
	}
	allowed := strings.Fields("candidate-helper execution-plan.json execution-approval.json source-fence-intent.json source-fenced.json armed.json pre-dispatch-refused.json native-handoff.json native-gate-intent.json native-gate-publication.json original-runtime.json launcher-prepared.json launcher-target-originals.json launcher-original-cli.bin launcher-original-tui.bin")
	excluded := strings.Fields("original-runtime native-handoff.sock source-restoration-approval.json source-restored.json source-retire-dispatcher.json source-retire-gate.json source-restoration-closed.json")
	evidence := map[string]string{}
	backupIdentity := map[string]os.FileInfo{}
	for _, name := range names {
		if slices.Contains(excluded, name) {
			continue
		}
		if !slices.Contains(allowed, name) {
			return errors.New("APK source restoration contains unknown or attempted native effects")
		}
		mode := os.FileMode(0600)
		if name == "candidate-helper" {
			mode = 0700
		}
		sum, info, err := apkDebtHashBackup(r.root, name, mode, r.uid, r.gid)
		if err != nil {
			return err
		}
		evidence[name] = sum
		backupIdentity[name] = info
	}
	for _, name := range strings.Fields("execution-plan.json execution-approval.json source-fence-intent.json native-handoff.json native-gate-intent.json original-runtime.json candidate-helper") {
		if !nativeDebtHex(evidence[name]) {
			return errors.New("APK source restoration omits original custody")
		}
	}
	var closed nativeDebtSourceRestoreClosed
	if err := r.decode("source-restoration-closed.json", &closed); err != nil {
		return err
	}
	if closed.Schema != "syswarden-apk-source-restoration-closed/v1" || closed.ExecutionSHA256 != digest || closed.Action != apkDebtRestoreAction {
		return errors.New("APK source restoration closure is invalid")
	}
	var review apkDebtRestorationReview
	if err := r.decode("source-restoration-approval.json", &review); err != nil {
		return err
	}
	original, err := apkDebtOriginal(plan)
	if err != nil {
		return err
	}
	if review.Schema != "syswarden-apk-source-restoration-review/v1" || review.ExecutionSHA256 != digest || review.PreparationSHA256 != plan.PreparationSHA256 || review.Action != apkDebtRestoreAction || review.Original != original || !reflect.DeepEqual(review.Evidence, evidence) {
		return errors.New("APK source restoration differs from independently reviewed original evidence")
	}
	if len(review.EvidenceIdentities) != 0 || evidence["native-gate-publication.json"] != "" {
		if err := verifyAPKDebtReviewIdentities(r, review.EvidenceIdentities, evidence); err != nil {
			return err
		}
	}
	var handoff apkDebtNativeHandoffRecord
	if err := r.decode("native-handoff.json", &handoff); err != nil {
		return err
	}
	if !apkDebtRecoveryHandoffSchema(handoff.Schema) || handoff.PlanSHA256 != digest || handoff.ApprovalSHA256 != r.digest("execution-approval.json") || handoff.Helper.SHA256 != plan.CandidateCLISHA256 || evidence["candidate-helper"] != plan.CandidateCLISHA256 {
		return errors.New("APK restored source handoff is not approved")
	}
	if err := verifyAPKDebtOptionalPublication(r, digest, plan, "source"); err != nil {
		return err
	}
	if _, err := verifyAPKDebtFenceIntent(r, digest, plan, handoff); err != nil {
		return err
	}
	fencedSHA := ""
	if !r.absent("source-fenced.json") {
		raw, err := r.read("source-fenced.json")
		if err != nil {
			return err
		}
		fencedSHA = nativeDebtDigest(raw)
		if err := verifyAPKDebtFence(r, digest, plan, handoff, apkDebtExecutionEvent{SourceFenceSHA256: fencedSHA}); err != nil {
			return err
		}
	}
	for _, state := range []string{"armed", "pre-dispatch-refused"} {
		if r.absent(state + ".json") {
			continue
		}
		var event apkDebtExecutionEvent
		if err := r.decode(state+".json", &event); err != nil {
			return err
		}
		if event.Schema != apkDebtSchema || event.State != state || event.PlanSHA256 != digest || event.ApprovalSHA256 != handoff.ApprovalSHA256 || event.LauncherReceiptSHA256 != "" || event.ObservationSHA256 != "" || event.ProductAccepted {
			return errors.New("APK source restoration has ambiguous pre-dispatch evidence")
		}
		if state == "armed" {
			if !nativeDebtHex(fencedSHA) || event.SourceFenceSHA256 != fencedSHA || event.NativeHandoffSHA256 != r.digest("native-handoff.json") || event.Failure != "" {
				return errors.New("APK armed source lacks its positive fence")
			}
		} else if event.SourceFenceSHA256 != "" || event.NativeHandoffSHA256 != "" || event.Failure == "" {
			return errors.New("APK pre-dispatch refusal event is invalid")
		}
	}
	var restored apkDebtRestored
	if err := r.decode("source-restored.json", &restored); err != nil {
		return err
	}
	if restored.Schema != "syswarden-apk-source-restored/v1" || restored.ExecutionSHA256 != digest || restored.ApprovalSHA256 != r.digest("source-restoration-approval.json") || restored.Original != original || !nativeDebtSameSourceExceptChangeTime(restored.Restored, original) {
		return errors.New("APK source restoration has no exact permission witness")
	}
	if err := verifyAPKDebtRetiredGates(r, digest, handoff, "source"); err != nil {
		return err
	}
	for _, name := range []string{"source-restoration-approval.json", "source-restored.json", "source-retire-dispatcher.json", "source-retire-gate.json"} {
		raw, err := r.read(name)
		if err != nil {
			return err
		}
		evidence[name] = nativeDebtDigest(raw)
	}
	if !reflect.DeepEqual(closed.Records, evidence) {
		return errors.New("APK restoration closure omits or changes original evidence")
	}
	for name, info := range backupIdentity {
		mode := os.FileMode(0600)
		if name == "candidate-helper" {
			mode = 0700
		}
		sum, current, err := apkDebtHashBackup(r.root, name, mode, r.uid, r.gid)
		if err != nil || sum != evidence[name] || !nativeDebtSameStat(info, current) {
			return errors.New("APK restoration original evidence changed before admission")
		}
	}
	for name, original := range backupIdentity {
		current, err := r.root.Lstat(name)
		if err != nil || !nativeDebtSameStat(original, current) {
			return errors.New("APK restoration original named evidence changed after hashing")
		}
	}
	confirmed, err := apkDebtNames(r.root, 64)
	if err != nil || !slices.Equal(names, confirmed) {
		return errors.New("APK restoration inventory changed")
	}
	return r.revalidate()
}
