//go:build linux

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
)

const apkDebtRoot = "var/backups/syswarden-apk-transitions-v1"
const apkDebtSchema = "syswarden-apk-execution/v1"
const apkDebtHandoffSchema = "syswarden-apk-native-handoff/v1"

// VerifyAPKUpdateDebt consumes immutable native evidence without creating paths,
// repairing journals or completing a transition. An already running core keeps
// its original authority; a new startup requires positive resource closure.
func VerifyAPKUpdateDebt(ctx context.Context) error {
	if err := VerifyAPKRemovalDebt(ctx); err != nil {
		return err
	}
	return verifyAPKUpdateDebtAt(ctx, "/", 0, 0)
}

func apkDebtNames(root *os.Root, limit int) ([]string, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	names, e := f.Readdirnames(limit + 1)
	c := f.Close()
	if e != nil && !errors.Is(e, io.EOF) || c != nil || len(names) > limit {
		return nil, errors.New("APK debt inventory is incomplete or exceeds its bound")
	}
	slices.Sort(names)
	return names, nil
}

// Every component is inspected without following links, including the nearest
// existing parent of an absent path. Inspection never provisions a directory.
func apkDebtAncestry(host, relative string, uid, gid uint32) error {
	current := host
	for _, part := range append([]string{""}, strings.Split(relative, "/")...) {
		if part != "" {
			current = filepath.Join(current, part)
		}
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || st.Uid != uid || st.Gid != gid {
			return errors.New("APK debt ancestry is unsafe")
		}
	}
	return nil
}

var errAPKUnknownTerminalEvidence = errors.New("APK terminal has unknown or unresolved evidence")

// Normal startup always passes a nil review. Only the CLI can construct the
// separate post-erasure reader for one authenticated operator retention.
type apkDebtOperatorReview interface {
	executionDigest() string
	validateSource(digest string, plan apkDebtExecutionPlan, reader *apkDebtReader) error
	readRetirement(reader *apkDebtReader) (bool, error)
	checksMarkerSeparately() bool
	absentParent(host, path string, retirement []byte, uid, gid uint32) (bool, error)
}

func verifyAPKUpdateDebtAt(ctx context.Context, host string, uid, gid uint32) error {
	return verifyAPKUpdateDebtForRetention(ctx, host, uid, gid, nil)
}

func verifyAPKUpdateDebtForRetention(ctx context.Context, host string, uid, gid uint32, retention apkDebtOperatorReview) (result error) {
	if retention != nil && !nativeDebtHex(retention.executionDigest()) {
		return errors.New("APK operator review has no original execution")
	}
	if ctx == nil || !filepath.IsAbs(host) || filepath.Clean(host) != host {
		return errors.New("APK debt requires an exact host and context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	gateParents, err := captureAPKDebtGateProof(host, uid, gid)
	if err != nil {
		return err
	}
	defer func() {
		final, err := captureAPKDebtGateProof(host, uid, gid)
		if err == nil && !sameAPKDebtGateProof(gateParents, final) {
			err = errors.New("APK gate ancestry changed during complete debt inspection")
		}
		result = errors.Join(result, err)
	}()
	if err := apkDebtAncestry(host, apkDebtRoot, uid, gid); errors.Is(err, os.ErrNotExist) && retention == nil {
		return ctx.Err()
	} else if err != nil {
		return err
	}
	path := filepath.Join(host, apkDebtRoot)
	root, before, err := nativeDebtDirectory(path, uid, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	children := map[string]os.FileInfo{}
	names, err := apkDebtNames(root, 4096)
	if err != nil {
		return err
	}
	if retention != nil && !slices.Contains(names, "execution-"+retention.executionDigest()) {
		return errors.New("APK operator retention execution is absent")
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		execution := strings.HasPrefix(name, "execution-")
		digest := name
		if execution {
			digest = strings.TrimPrefix(name, "execution-")
		}
		if !nativeDebtHex(digest) {
			return errors.New("APK transition has pending or unknown custody")
		}
		child, original, err := nativeDebtDirectory(filepath.Join(path, name), uid, gid)
		if err != nil {
			return err
		}
		children[name] = original
		if execution {
			var reviewed apkDebtOperatorReview
			if retention != nil && digest == retention.executionDigest() {
				err = verifyAPKDebtExecutionWithRetention(child, digest, uid, gid, nil, retention)
				reviewed = retention
			} else {
				err = verifyAPKDebtExecution(child, digest, uid, gid)
			}
			if err == nil {
				err = verifyAPKDebtRetirementParents(child, host, uid, gid, reviewed)
			}
		} else {
			var raw []byte
			raw, err = nativeDebtRead(child, "plan.json", uid, gid)
			if err == nil && nativeDebtDigest(raw) != digest {
				err = errors.New("APK preparation identity changed")
			}
		}
		named, e := root.Lstat(name)
		c := child.Close()
		if err != nil || e != nil || c != nil || !nativeDebtSameStat(original, named) {
			return errors.Join(err, e, c, errors.New("APK transition custody is unresolved"))
		}
	}
	for name, original := range children {
		named, err := root.Lstat(name)
		if err != nil || !nativeDebtSameStat(original, named) {
			return errors.New("APK transition directory changed before complete admission")
		}
	}
	confirmed, err := apkDebtNames(root, 4096)
	after, e := os.Lstat(path)
	if err != nil || e != nil || !slices.Equal(names, confirmed) || !nativeDebtSameStat(before, after) {
		return errors.New("APK debt root changed during inspection")
	}
	return ctx.Err()
}

type apkDebtReader struct {
	afterOriginalRead func()
	root              *os.Root
	uid, gid          uint32
	records           map[string][]byte
	identities        map[string]os.FileInfo
}

func (r *apkDebtReader) read(name string) ([]byte, error) {
	before, beforeErr := r.root.Lstat(name)
	if beforeErr != nil {
		return nil, beforeErr
	}
	raw, err := nativeDebtRead(r.root, name, r.uid, r.gid)
	if err != nil {
		return nil, err
	}
	info, err := r.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !nativeDebtSameStat(before, info) {
		return nil, errors.New("APK debt evidence name changed while capturing identity")
	}
	if old, ok := r.records[name]; ok && (!bytes.Equal(old, raw) || !nativeDebtSameStat(r.identities[name], info)) {
		return nil, errors.New("APK debt evidence changed between reads")
	}
	r.records[name] = raw
	r.identities[name] = info
	return raw, nil
}
func (r *apkDebtReader) decode(name string, value any) error {
	raw, err := r.read(name)
	if err != nil {
		return fmt.Errorf("APK debt requires %s: %w", name, err)
	}
	return nativeDebtJSON(raw, value)
}
func (r *apkDebtReader) absent(name string) bool {
	_, err := r.root.Lstat(name)
	return errors.Is(err, os.ErrNotExist)
}
func (r *apkDebtReader) digest(name string) string { return nativeDebtDigest(r.records[name]) }
func (r *apkDebtReader) revalidate() error {
	for name, raw := range r.records {
		again, err := nativeDebtRead(r.root, name, r.uid, r.gid)
		info, e := r.root.Lstat(name)
		if err != nil || e != nil || !bytes.Equal(raw, again) || !nativeDebtSameStat(r.identities[name], info) {
			return errors.New("APK debt evidence changed before admission")
		}
	}
	return r.revalidateNames()
}

func (r *apkDebtReader) revalidateNames() error {
	for name, original := range r.identities {
		current, err := r.root.Lstat(name)
		if err != nil || !nativeDebtSameStat(original, current) {
			return errors.New("APK debt named evidence changed after complete hashing")
		}
	}
	return nil
}
func apkDebtJSONDigest(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return nativeDebtDigest(append(raw, '\n'))
}

func verifyAPKDebtExecution(root *os.Root, digest string, uid, gid uint32) (result error) {
	return verifyAPKDebtExecutionUsing(root, digest, uid, gid, nil)
}

func verifyAPKDebtExecutionUsing(root *os.Root, digest string, uid, gid uint32, afterOriginalRead func()) error {
	return verifyAPKDebtExecutionWithRetention(root, digest, uid, gid, afterOriginalRead, nil)
}

func verifyAPKDebtExecutionWithRetention(root *os.Root, digest string, uid, gid uint32, afterOriginalRead func(), retention apkDebtOperatorReview) (result error) {
	r := &apkDebtReader{afterOriginalRead: afterOriginalRead, root: root, uid: uid, gid: gid, records: map[string][]byte{}, identities: map[string]os.FileInfo{}}
	names, err := apkDebtNames(root, 64)
	if err != nil {
		return err
	}
	// Every route, including early recovery admission, rechecks full names and
	// typed excluded entries after all semantic reads and final byte hashing.
	special := map[string]os.FileInfo{}
	for _, name := range []string{"original-runtime", "native-handoff.sock"} {
		info, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		identity, err := apkDebtIdentity(info)
		mode := uint32(syscall.S_IFDIR | 0750)
		if name == "native-handoff.sock" {
			mode = syscall.S_IFSOCK | 0600
		}
		if err != nil || identity.Mode != mode || identity.UID != uid || identity.GID != gid || identity.Inode == 0 || name == "native-handoff.sock" && identity.Links != 1 {
			return errors.New("APK excluded journal entry has unsafe type or ownership")
		}
		special[name] = info
	}
	defer func() {
		result = errors.Join(result, r.revalidate())
		var plan apkDebtExecutionPlan
		if raw := r.records["execution-plan.json"]; len(raw) != 0 && nativeDebtJSON(raw, &plan) == nil && (plan.RecoveryPreCommitRequired && !r.absent("native-result.json") || !r.absent("native-gate-publication.json")) {
			result = errors.Join(result, verifyAPKDebtOriginalRetained(r, plan))
		}
		result = errors.Join(result, r.revalidateNames())
		for name, original := range special {
			current, err := root.Lstat(name)
			if err != nil || !nativeDebtSameStat(original, current) {
				result = errors.Join(result, errors.New("APK excluded journal entry changed before admission"), err)
			}
		}
		confirmed, err := apkDebtNames(root, 64)
		if err != nil || !slices.Equal(names, confirmed) {
			result = errors.Join(result, errors.New("APK complete journal inventory changed before admission"), err)
		}
	}()
	var plan apkDebtExecutionPlan
	if err := r.decode("execution-plan.json", &plan); err != nil {
		return err
	}
	if r.digest("execution-plan.json") != digest || plan.Schema != apkDebtSchema || plan.ProductAccepted || !nativeDebtHex(plan.PreparationSHA256) || !nativeDebtHex(plan.EffectPlanSHA256) || !nativeDebtHex(plan.CandidateSHA256) || !nativeDebtHex(plan.CandidateCLISHA256) || !nativeDebtHex(plan.CandidateCapabilitySHA256) || !nativeDebtHex(plan.InventorySHA256) || !nativeDebtHex(plan.OriginalLaunchersSHA256) || plan.OverlaySHA256 != nativeDebtDigest([]byte("usr/local/bin/syswarden\nusr/local/bin/syswarden-tui\n")) {
		return errors.New("APK execution proposal is invalid")
	}
	if err := apkDebtValidatePlan(plan); err != nil {
		return err
	}
	if err := verifyAPKDebtRecoveryPreCommitRequirement(r, plan); err != nil {
		return err
	}
	if plan.SourceExecutableFence != "" && plan.SourceExecutableFence != nativeDebtHistoricalFence {
		return errors.New("APK source fence is unknown")
	}
	if retention != nil {
		if err := retention.validateSource(digest, plan, r); err != nil {
			return err
		}
	}
	if r.absent("execution-approval.json") {
		return verifyAPKDebtUnapproved(r, names)
	}

	var approval apkDebtExecutionApproval
	if err := r.decode("execution-approval.json", &approval); err != nil {
		return err
	}
	if approval != (apkDebtExecutionApproval{apkDebtSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256}) {
		return errors.New("APK execution approval differs from its proposal")
	}
	if !r.absent("pre-exclusion-closed.json") {
		return verifyAPKDebtPreExclusion(r, digest, plan)
	}
	if !r.absent("source-restoration-closed.json") {
		return verifyAPKDebtRestoration(r, digest, plan)
	}
	// An approved proposal is debt even before armed.json. Publishing a dispatcher
	// can precede arming, and removing both gates does not close that crash window.
	if err := verifyAPKDebtTerminal(r, digest, plan); err != nil {
		return err
	}
	allowed := strings.Fields("source-fence-intent.json source-fenced.json candidate-helper execution-plan.json execution-approval.json armed.json native-started.json observed.json completed.json resources-closed.json native-result.json native-output.txt post-attestation.json observed-host-snapshot.json native-child.json native-handoff.json native-gate-intent.json native-gate-publication.json native-handoff.sock native-post-commit-database.txt native-hook-pre-commit.json native-hook-pre-upgrade.json native-hook-post-upgrade.json native-hook-post-commit.json original-runtime original-runtime.json launcher-prepared.json launcher-custody.json launcher-target-observation.json launcher-target-originals.json launcher-original-cli.bin launcher-original-tui.bin launcher-created-cli.json launcher-created-tui.json intent-launcher-created-cli.json intent-launcher-created-tui.json terminal-retirement-intent.json terminal-retire-dispatcher.json terminal-retire-gate.json terminal-finalized.json terminal-finalizing.json terminal-closed.json inactive-recovery-approval.json active-recovery-approval.json")
	if plan.HookDirectoryOrigin != nil {
		allowed = append(allowed, APKHookDirectoryMarkerRecord)
	}
	if plan.ManagedHookParent != nil {
		var report apkDebtHistoricalHookPublication
		if err := r.decode(apkDebtHistoricalHookPublicationName, &report); err != nil {
			return err
		}
		allowed = append(allowed, apkDebtHistoricalHookPublicationName, "managed-hook-armed")
		for index := 1; index <= report.Hook.Attempts && index <= 8; index++ {
			allowed = append(allowed, fmt.Sprintf("managed-hook-attempt-%d.json", index))
		}
	}
	if retention != nil {
		allowedRetirement, err := retention.readRetirement(r)
		if err != nil {
			return err
		}
		if allowedRetirement {
			allowed = append(allowed, "launcher-retirement.json")
			if plan.ManagedHookParent != nil && !r.absent("managed-hook-retirement.json") {
				if err := verifyAPKHistoricalHookWithdrawal(r); err != nil {
					return err
				}
				allowed = append(allowed, "managed-hook-retirement.json", "managed-hook-quarantined")
				if !retention.checksMarkerSeparately() {
					quarantines, err := historicalLauncherRetirementInventory(r, plan)
					if err != nil {
						return err
					}
					allowed = append(allowed, quarantines...)
				}
			}
		}
	}
	for _, name := range names {
		if !slices.Contains(allowed, name) {
			return errAPKUnknownTerminalEvidence
		}
	}
	confirmed, err := apkDebtNames(root, 64)
	if err != nil || !slices.Equal(names, confirmed) {
		return errors.New("APK execution inventory changed")
	}
	return r.revalidate()
}

func verifyAPKDebtTerminal(r *apkDebtReader, digest string, plan apkDebtExecutionPlan) error {
	var closed apkDebtTerminalClosureRecord
	if err := r.decode("terminal-closed.json", &closed); err != nil {
		return err
	}
	var handoff apkDebtNativeHandoffRecord
	if err := r.decode("native-handoff.json", &handoff); err != nil {
		return err
	}
	if !apkDebtRecoveryHandoffSchema(handoff.Schema) || handoff.PlanSHA256 != digest || handoff.ApprovalSHA256 != r.digest("execution-approval.json") || handoff.Helper.SHA256 != plan.CandidateCLISHA256 || handoff.Coordinator.PID <= 1 || handoff.Coordinator.Start == 0 {
		return errors.New("APK handoff lacks its approved coordinator")
	}
	if err := verifyAPKDebtOptionalPublication(r, digest, plan, "terminal"); err != nil {
		return err
	}
	var completed apkDebtExecutionEvent
	if err := r.decode("completed.json", &completed); err != nil {
		return err
	}
	for _, state := range []string{"armed", "native-started", "observed", "completed", "resources-closed"} {
		var event apkDebtExecutionEvent
		if err := r.decode(state+".json", &event); err != nil {
			return err
		}
		if event.Schema != apkDebtSchema || event.State != state || event.PlanSHA256 != digest || event.ApprovalSHA256 != handoff.ApprovalSHA256 || event.NativeHandoffSHA256 != r.digest("native-handoff.json") || event.SourceFenceSHA256 != completed.SourceFenceSHA256 || event.ProductAccepted || event.Failure != "" {
			return errors.New("APK execution phase chain is inconsistent")
		}
		if state == "armed" || state == "native-started" {
			if event.LauncherReceiptSHA256 != "" || event.ObservationSHA256 != "" {
				return errors.New("APK dispatch phase contains premature completion")
			}
		}
		if state == "resources-closed" {
			event.State = "completed"
			if event != completed {
				return errors.New("APK resource closure differs from native completion")
			}
		}
	}
	if !nativeDebtHex(completed.LauncherReceiptSHA256) || !nativeDebtHex(completed.ObservationSHA256) {
		return errors.New("APK completion omits its independent observations")
	}
	if err := verifyAPKDebtFence(r, digest, plan, handoff, completed); err != nil {
		return err
	}
	var observed apkDebtExecutionObservation
	if err := r.decode("post-attestation.json", &observed); err != nil {
		return err
	}
	if r.digest("post-attestation.json") != completed.ObservationSHA256 || observed.Schema != apkDebtSchema || observed.CandidateCLISHA256 != plan.CandidateCLISHA256 || observed.CandidateCapabilitySHA256 != plan.CandidateCapabilitySHA256 || observed.CandidateVersion == "" || !nativeDebtHex(observed.HostSnapshotSHA256) {
		return errors.New("APK result observation differs from its candidate")
	}
	raw, err := r.read("observed-host-snapshot.json")
	if err != nil || nativeDebtDigest(raw) != observed.HostSnapshotSHA256 {
		return errors.New("APK observed host snapshot changed")
	}
	var observedEvent apkDebtExecutionEvent
	if err := r.decode("observed.json", &observedEvent); err != nil {
		return err
	}
	if observedEvent.LauncherReceiptSHA256 != "" || observedEvent.ObservationSHA256 != observed.HostSnapshotSHA256 {
		return errors.New("APK observed phase differs from its exact host snapshot")
	}

	var result apkDebtNativeResultRecord
	if err := r.decode("native-result.json", &result); err != nil {
		return err
	}
	if result.Schema != apkDebtSchema || result.PlanSHA256 != digest || result.ApprovalSHA256 != handoff.ApprovalSHA256 || result.HandoffSHA256 != r.digest("native-handoff.json") || !result.NativeExited {
		return errors.New("APK native result is not positively closed")
	}
	raw, err = r.read("native-output.txt")
	if err != nil || nativeDebtDigest(raw) != result.OutputSHA256 {
		return errors.New("APK native result output changed")
	}
	var child nativeDebtFenceProcess
	if err := r.decode("native-child.json", &child); err != nil {
		return err
	}
	if child.PID <= 1 || child.Start == 0 || child.ParentPID != handoff.Coordinator.PID || !nativeDebtHex(child.Executable.SHA256) {
		return errors.New("APK native child differs from its coordinator")
	}
	if err := verifyAPKDebtRecoveryPreCommit(r, digest, plan, handoff, child, result.RecoveryPreCommit); err != nil {
		return err
	}
	for i, phase := range []string{"pre-commit", "pre-upgrade", "post-upgrade", "post-commit"} {
		var ack apkDebtNativeHookAcknowledgment
		name := "native-hook-" + phase + ".json"
		if err := r.decode(name, &ack); err != nil {
			return err
		}
		if r.digest(name) != result.Acknowledgments[i] || ack.Native != child || ack.Helper.PID <= 1 || ack.Helper.ParentPID != child.PID || ack.Helper.Executable.SHA256 != plan.CandidateCLISHA256 || ack.Request != (apkDebtNativeHookPacket{apkDebtHandoffSchema, digest, r.digest("native-handoff.json"), phase, "request"}) {
			return errors.New("APK native hook acknowledgement is inconsistent")
		}
		if phase != "post-upgrade" && ack.Helper.Executable != handoff.Helper {
			return errors.New("APK native hook retained helper changed")
		}
		if phase == "post-commit" {
			raw, err := r.read("native-post-commit-database.txt")
			if err != nil || nativeDebtDigest(raw) != ack.DatabaseSHA256 {
				return errors.New("APK committed database witness changed")
			}
		} else if ack.DatabaseSHA256 != "" {
			return errors.New("APK hook contains premature database completion")
		}
	}
	var receipt, prepared apkDebtLauncherReceipt
	if err := r.decode("launcher-custody.json", &receipt); err != nil {
		return err
	}
	if err := r.decode("launcher-prepared.json", &prepared); err != nil {
		return err
	}
	binding := apkDebtLauncherCustodyBinding{digest, handoff.ApprovalSHA256, plan.CandidateSHA256, plan.CandidateCLISHA256, plan.CandidateCapabilitySHA256, plan.InventorySHA256, plan.OriginalLaunchersSHA256}
	if receipt.Schema != "syswarden-apk-launcher-custody/v1" || receipt.Purpose != "committed-launcher-custody" || prepared.Schema != receipt.Schema || prepared.Purpose != "prepared-launcher-custody" || receipt.Binding != binding || prepared.Binding != binding || receipt.PreparedSHA256 != r.digest("launcher-prepared.json") || prepared.PreparedSHA256 != "" || r.digest("launcher-custody.json") != completed.LauncherReceiptSHA256 {
		return errors.New("APK launcher custody is not bound to the approved result")
	}
	if err := verifyHistoricalLauncherReceipt(plan, prepared, receipt); err != nil {
		return err
	}
	for _, item := range []struct{ name, digest string }{{"launcher-target-observation.json", receipt.TargetObservationSHA256}, {"launcher-target-originals.json", receipt.TargetOriginalsSHA256}} {
		if item.digest != "" {
			raw, err := r.read(item.name)
			if err != nil || nativeDebtDigest(raw) != item.digest {
				return errors.New("APK launcher target custody changed")
			}
		}
	}
	intent := struct {
		Schema  string `json:"schema"`
		Plan    string `json:"plan_sha256"`
		Handoff string `json:"handoff_sha256"`
		Receipt string `json:"launcher_receipt_sha256"`
	}{apkDebtSchema, digest, r.digest("native-handoff.json"), completed.LauncherReceiptSHA256}
	for _, name := range []string{"terminal-finalizing.json", "terminal-retirement-intent.json", "terminal-finalized.json"} {
		raw, err := r.read(name)
		if err != nil || nativeDebtDigest(raw) != apkDebtJSONDigest(intent) {
			return errors.New("APK terminal resource retirement chain is inconsistent")
		}
	}
	recovery, err := verifyAPKDebtRecovery(r, digest, plan)
	if err != nil {
		return err
	}
	markerSHA := ""
	if plan.HookDirectoryOrigin != nil {
		if _, err := readAPKHookMarkerBinding(r, digest, plan); err != nil {
			return err
		}
		markerSHA = r.digest(APKHookDirectoryMarkerRecord)
	}
	managedSHA := ""
	if plan.ManagedHookParent != nil {
		if err := verifyAPKHistoricalManagedHookClosure(r, digest, plan, completed.LauncherReceiptSHA256); err != nil {
			return err
		}
		managedSHA = r.digest(apkDebtHistoricalHookPublicationName)
	}
	if closed != (apkDebtTerminalClosureRecord{apkDebtSchema, digest, r.digest("native-handoff.json"), completed.LauncherReceiptSHA256, r.digest("terminal-finalized.json"), recovery, markerSHA, managedSHA}) {
		return errors.New("APK terminal closure differs from its exact completed resources")
	}
	return verifyAPKDebtRetiredGates(r, digest, handoff, "terminal")
}

func apkDebtGateBytes(digest string) []byte {
	return []byte("#!/bin/sh\nset -eu\ncase \"${1:-}\" in\npre-commit|pre-upgrade|post-commit) helper=/var/backups/syswarden-apk-transitions-v1/execution-" + digest + "/candidate-helper ;;\npost-upgrade) helper=/opt/syswarden/bin/syswarden-cli ;;\n*) exit 1 ;;\nesac\nexec \"$helper\" internal-apk-transition-hook --execution-plan " + digest + " --phase \"$1\"\n")
}
func verifyAPKDebtRetiredGates(r *apkDebtReader, digest string, handoff apkDebtNativeHandoffRecord, prefix string) error {
	body := apkDebtGateBytes(digest)
	var gate struct {
		Plan string `json:"plan_sha256"`
		Body string `json:"body_sha256"`
	}
	if err := r.decode("native-gate-intent.json", &gate); err != nil {
		return err
	}
	if gate.Plan != digest || gate.Body != nativeDebtDigest(body) {
		return errors.New("APK original gate intent changed")
	}
	for _, item := range []struct {
		name, record string
		mode         uint32
		original     apkDebtTransitionHostEntry
	}{{"active-hook", prefix + "-retire-dispatcher.json", 0700, handoff.Active}, {"syswarden-transition-v1", prefix + "-retire-gate.json", 0755, handoff.Hook}} {
		original := item.original
		if original.Path != item.name || original.Absent || original.LinkTarget != "" || original.Identity.Mode != syscall.S_IFREG|item.mode || original.Identity.Links != 1 || original.Identity.UID != 0 || original.Identity.GID != 0 || !bytes.Equal(original.Content, body) {
			return errors.New("APK retired gate is not the exact compiled dispatcher")
		}
		var retired apkDebtTerminalGateRetirement
		if err := r.decode(item.record, &retired); err != nil {
			return err
		}
		if retired.Schema != apkDebtSchema || retired.Name != item.name || !reflect.DeepEqual(retired.Original, original) || !strings.HasPrefix(retired.Quarantine, ".syswarden-apk-retired-") || len(retired.Quarantine) != len(".syswarden-apk-retired-")+32 || strings.Contains(retired.Quarantine, "/") || strings.Trim(strings.TrimPrefix(retired.Quarantine, ".syswarden-apk-retired-"), "0123456789abcdef") != "" || retired.Parent.Mode&syscall.S_IFMT != syscall.S_IFDIR || retired.Parent.Mode&0022 != 0 || retired.Parent.UID != 0 || retired.Parent.GID != 0 {
			return errors.New("APK gate retirement lacks exact protected custody")
		}
	}
	return nil
}

func verifyAPKDebtRetirementParents(root *os.Root, host string, uid, gid uint32, reviewed apkDebtOperatorReview) error {
	prefix := "terminal"
	if _, err := root.Lstat("pre-exclusion-closed.json"); err == nil {
		prefix = "pre-exclusion"
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := root.Lstat("source-restoration-closed.json"); err == nil {
		prefix = "source"
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := root.Lstat("execution-approval.json"); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	for _, item := range []struct{ path, name, record string }{{apkDebtRoot, "active-hook", prefix + "-retire-dispatcher.json"}, {"etc/apk/commit_hooks.d", "syswarden-transition-v1", prefix + "-retire-gate.json"}} {
		raw, err := nativeDebtRead(root, item.record, uid, gid)
		var retired apkDebtTerminalGateRetirement
		if prefix == "pre-exclusion" && errors.Is(err, os.ErrNotExist) {
			suffix := "dispatcher"
			if item.name == "syswarden-transition-v1" {
				suffix = "gate"
			}
			absentRaw, readErr := nativeDebtRead(root, "pre-exclusion-absent-"+suffix+".json", uid, gid)
			var absent apkDebtAbsentGate
			publicationRaw, publicationErr := nativeDebtRead(root, "native-gate-publication.json", uid, gid)
			var publication apkDebtGatePublicationIntent
			if readErr != nil || publicationErr != nil || nativeDebtJSON(absentRaw, &absent) != nil || nativeDebtJSON(publicationRaw, &publication) != nil || absent != (apkDebtAbsentGate{apkDebtPublicationSchema, nativeDebtDigest(publicationRaw), item.name}) {
				return errors.New("APK absent gate parent has no bound publication")
			}
			retired.Parent = publication.Dispatcher.Parent
			if suffix == "gate" {
				retired.Parent = publication.Hook.Parent
			}
		} else {
			if err != nil {
				return err
			}
			if err := nativeDebtJSON(raw, &retired); err != nil {
				return err
			}
		}
		if reviewed != nil && prefix == "terminal" {
			absent, err := reviewed.absentParent(host, item.path, raw, uid, gid)
			if err != nil {
				return err
			}
			if absent {
				continue
			}
		}
		if (reviewed == nil || !reviewed.checksMarkerSeparately()) && prefix == "terminal" && item.path == "etc/apk/commit_hooks.d" {
			if _, err := root.Lstat(APKHookDirectoryMarkerRecord); err == nil {
				if err := verifyClosedAPKHookMarkerParent(root, host, uid, gid, ""); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := apkDebtAncestry(host, item.path, uid, gid); err != nil {
			return err
		}
		path := filepath.Join(host, item.path)
		before, err := os.Lstat(path)
		if err != nil {
			return err
		}
		parent, err := os.OpenRoot(path)
		if err != nil {
			return err
		}
		opened, err := parent.Stat(".")
		if err != nil || !nativeDebtSameStat(before, opened) {
			return errors.Join(err, parent.Close(), errors.New("APK gate retirement parent changed"))
		}
		st, ok := opened.Sys().(*syscall.Stat_t)
		expected := retired.Parent
		_, namedErr := parent.Lstat(item.name)
		quarantineErr := error(os.ErrNotExist)
		if retired.Quarantine != "" {
			_, quarantineErr = parent.Lstat(retired.Quarantine)
		}
		after, afterErr := os.Lstat(path)
		closeErr := parent.Close()
		if !ok || st.Dev != expected.Device || st.Ino != expected.Inode || st.Mode != expected.Mode || st.Uid != expected.UID || st.Gid != expected.GID || !errors.Is(namedErr, os.ErrNotExist) || !errors.Is(quarantineErr, os.ErrNotExist) || afterErr != nil || closeErr != nil || !nativeDebtSameStat(before, after) {
			return errors.New("APK gate retirement ancestry or positive absence changed")
		}
	}
	return nil
}

// Capture the nearest existing protected ancestor for absent roots as well as
// every existing component. Final inspection repeats gate absence across this
// exact ancestry even when no execution directory was initially present.
func captureAPKDebtGateProof(host string, uid, gid uint32) (map[string]os.FileInfo, error) {
	proof := map[string]os.FileInfo{}
	for _, item := range []struct{ parent, name, quarantine string }{{apkDebtRoot, "active-hook", ".syswarden-apk-retired-"}, {"etc/apk/commit_hooks.d", "syswarden-transition-v1", ".syswarden-apk-retired-"}, {"var/backups/syswarden-apk-launchers-v1", "pending.json", ".syswarden-quarantine-"}} {
		current := host
		exists := true
		for _, part := range append([]string{""}, strings.Split(item.parent, "/")...) {
			if part != "" {
				current = filepath.Join(current, part)
			}
			info, err := os.Lstat(current)
			if errors.Is(err, os.ErrNotExist) {
				proof[current] = nil
				exists = false
				break
			}
			if err != nil {
				return nil, err
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || st.Uid != uid || st.Gid != gid {
				return nil, errors.New("APK gate ancestry is unsafe")
			}
			if old, seen := proof[current]; seen && (old == nil || !sameAPKDebtDirectoryIdentity(old, info)) {
				return nil, errors.New("APK shared gate ancestry changed")
			}
			proof[current] = info
		}
		if !exists {
			continue
		}
		before := proof[current]
		if item.name == "pending.json" && before.Mode() != os.ModeDir|0700 {
			return nil, errors.New("APK launcher pending custody directory is not private")
		}
		root, err := os.OpenRoot(current)
		if err != nil {
			return nil, err
		}
		opened, err := root.Stat(".")
		if err != nil || !nativeDebtSameStat(before, opened) {
			return nil, errors.Join(err, root.Close(), errors.New("APK gate parent changed while opening"))
		}
		names, err := apkDebtNames(root, 4096)
		for _, name := range names {
			if name == item.name || strings.HasPrefix(name, item.quarantine) {
				err = errors.Join(err, errors.New("APK native gate retirement remains pending"))
			}
		}
		after, statErr := os.Lstat(current)
		closeErr := root.Close()
		if err != nil || statErr != nil || closeErr != nil || !nativeDebtSameStat(before, after) {
			return nil, errors.Join(err, statErr, closeErr, errors.New("APK gate absence is unresolved"))
		}
	}
	return proof, nil
}
func sameAPKDebtDirectoryIdentity(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, valid := b.Sys().(*syscall.Stat_t)
	return ok && valid && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Uid == y.Uid && x.Gid == y.Gid
}
func sameAPKDebtGateProof(a, b map[string]os.FileInfo) bool {
	if len(a) != len(b) {
		return false
	}
	for name, info := range a {
		next, exists := b[name]
		if !exists || !sameAPKDebtDirectoryIdentity(info, next) {
			return false
		}
	}
	return true
}

func verifyAPKDebtUnapproved(r *apkDebtReader, names []string) error {
	for _, name := range names {
		if name != "execution-plan.json" && name != "candidate-helper" {
			return errors.New("unapproved APK execution contains effect-bearing or unknown records")
		}
	}
	confirmed, err := apkDebtNames(r.root, 64)
	if err != nil || !slices.Equal(names, confirmed) || !r.absent("execution-approval.json") {
		return errors.New("APK execution approval or membership changed during review-only admission")
	}
	if err := r.revalidate(); err != nil {
		return err
	}
	final, err := apkDebtNames(r.root, 64)
	if err != nil || !slices.Equal(names, final) || !r.absent("execution-approval.json") {
		return errors.New("APK execution became approved before admission")
	}
	return nil
}
