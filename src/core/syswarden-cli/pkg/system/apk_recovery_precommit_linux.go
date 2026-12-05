//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkRecoveryPreCommitPhase = "recovery-pre-commit"

type apkRecoveryPreCommitObservation struct {
	Acknowledgment        apkNativeHookAcknowledgment `json:"acknowledgment"`
	OriginalRuntimeSHA256 string                      `json:"original_runtime_sha256"`
}

// Only the exact authenticated source hook creates this obligation. A current
// producer cannot drop it after the execution proposal has been reviewed.
func apkRecoveryPreCommitRequired(hooks *apkNativeHookProposal) (bool, error) {
	if hooks == nil {
		return false, errors.New("APK source hook inventory is unavailable")
	}
	found := false
	for _, entry := range hooks.Entries {
		if entry.Path != apkTransitionGateDirectory+"/syswarden-recovery" {
			continue
		}
		digest := apkTransitionDigest(entry.Content)
		if found || entry.Absent || entry.LinkTarget != "" || entry.Identity.Mode != syscall.S_IFREG|0755 || entry.Identity.Links != 1 || int64(entry.Identity.UID) != int64(os.Geteuid()) || int64(entry.Identity.GID) != int64(os.Getegid()) || entry.Identity.Size != int64(len(entry.Content)) || (digest != APKRecoveryHookSHA256() && digest != apkRecoveryHookSHA256) {
			return false, errors.New("APK source recovery hook is not the exact compiled operation")
		}
		found = true
	}
	return found, nil
}

func apkRecoveryPreCommitSource(plan apkExecutionPlan) (nativeActivationRuntimeFile, error) {
	var source nativeActivationRuntimeFile
	if plan.OriginalPayload == nil || plan.OriginalPayload.Schema != apkOriginalPayloadSchema || plan.OriginalPayload.Purpose != "retained-original-runtime-evidence-only" || !validSHA256(plan.OriginalPayload.PayloadSHA256) {
		return source, errors.New("APK recovery observation lacks its original payload proposal")
	}
	raw, err := apkExecutionJSON(plan.OriginalPayload)
	if err != nil || apkTransitionDigest(raw) != plan.OriginalPayloadSHA256 {
		return source, errors.New("APK recovery original payload proposal changed")
	}
	required, err := apkRecoveryPreCommitRequired(plan.NativeHooks)
	if err != nil || !required || !plan.RecoveryPreCommitRequired {
		return source, errors.New("APK recovery observation is not required by exact source hooks")
	}
	raw, err = apkExecutionJSON(plan.NativeHooks)
	if err != nil || apkTransitionDigest(raw) != plan.NativeHooksSHA256 {
		return source, errors.New("APK recovery source hook binding changed")
	}
	found := false
	for _, entry := range plan.OriginalPayload.Files {
		if entry.Path != "bin/syswarden-cli" {
			continue
		}
		if found || !validSHA256(entry.SHA256) || entry.Identity.Mode != syscall.S_IFREG|0750 || entry.Identity.Links != 1 || int64(entry.Identity.UID) != int64(os.Geteuid()) || int64(entry.Identity.GID) != int64(os.Getegid()) {
			return source, errors.New("APK original CLI is duplicated or malformed")
		}
		source = nativeActivationRuntimeFile{Identity: entry.Identity, SHA256: entry.SHA256}
		found = true
	}
	if !found {
		return source, errors.New("APK recovery original CLI is absent")
	}
	return source, nil
}

func verifyAPKRecoveryOriginalReceipt(plan apkExecutionPlan, raw []byte) error {
	var receipt apkOriginalPayloadRecord
	if decodeAPKTransitionJSON(raw, &receipt) != nil || plan.OriginalPayload == nil || receipt.Schema != apkOriginalPayloadSchema || receipt.ProposalSHA256 != plan.OriginalPayloadSHA256 || receipt.PayloadSHA256 != plan.OriginalPayload.PayloadSHA256 || receipt.RecoveryAuthorized {
		return errors.New("APK recovery observation original archive receipt differs from approval")
	}
	return nil
}

// Legacy records without this prospective obligation retain their old meaning.
// Current producers always bind it when the authenticated source hook is present.
func verifyAPKRecoveryPreCommitObservation(plan apkExecutionPlan, handoff apkNativeHandoffRecord, proof *apkRecoveryPreCommitObservation, child apkNativeProcess, handoffSHA string, original func() ([]byte, error)) error {
	if err := verifyAPKRecoveryPreCommitObligation(plan, handoff); err != nil {
		return err
	}
	if !plan.RecoveryPreCommitRequired {
		if proof != nil {
			return errors.New("APK native result contains an unexpected recovery observation")
		}
		return nil
	}
	if proof == nil {
		return errors.New("APK native result lacks its required recovery pre-commit observation")
	}
	source, err := apkRecoveryPreCommitSource(plan)
	if err != nil {
		return err
	}
	ack := proof.Acknowledgment
	if child.PID <= 1 || child.Start == 0 || child.ParentPID != handoff.Coordinator.PID || ack.DatabaseSHA256 != "" || ack.Native != child || ack.Helper.PID <= 1 || ack.Helper.Start == 0 || ack.Helper.ParentPID != child.PID || ack.Helper.Executable != source || ack.Request != (apkNativeHookPacket{apkNativeHandoffSchema, handoff.PlanSHA256, handoffSHA, apkRecoveryPreCommitPhase, "request"}) {
		return errors.New("APK recovery observation source, native identity or handoff changed")
	}
	raw, err := original()
	if err != nil {
		return err
	}
	if apkTransitionDigest(raw) != proof.OriginalRuntimeSHA256 {
		return errors.New("APK recovery observation original archive binding changed")
	}
	return verifyAPKRecoveryOriginalReceipt(plan, raw)
}

func loadAPKRecoveryPreCommitAuthority(directory *pinnedServiceDirectory, record apkNativeHandoffRecord) (apkExecutionPlan, nativeActivationRuntimeFile, []byte, error) {
	var plan apkExecutionPlan
	var source nativeActivationRuntimeFile
	raw, err := readAPKTransitionBytes(directory, "execution-plan.json", 1<<20)
	if err != nil {
		return plan, source, nil, err
	}
	if decodeAPKTransitionJSON(raw, &plan) != nil || apkTransitionDigest(raw) != record.PlanSHA256 || record.Schema != apkNativeHandoffSchemaV2 || !record.RecoveryPreCommitRequired || !plan.RecoveryPreCommitRequired {
		return plan, source, nil, errors.New("APK recovery observation lacks its exact required execution plan")
	}
	source, err = apkRecoveryPreCommitSource(plan)
	if err != nil {
		return plan, source, nil, err
	}
	raw, err = readAPKTransitionBytes(directory, "original-runtime.json", 1<<20)
	if err != nil {
		return plan, source, nil, err
	}
	if err := verifyAPKRecoveryOriginalReceipt(plan, raw); err != nil {
		return plan, source, nil, err
	}
	return plan, source, raw, nil
}

func (h *apkTransitionHandoff) authorizeRecoveryPreCommit(ctx context.Context, conn *net.UnixConn, child apkNativeProcess, request apkNativeHookPacket, credentials *unix.Ucred) error {
	if h == nil || h.listener == nil || h.hookDirectory == nil || h.revalidate == nil {
		return errors.New("APK recovery coordinator custody is closed or unavailable")
	}
	if !h.record.RecoveryPreCommitRequired || h.recoveryPreCommit != nil || h.phases > 1 {
		return errors.New("APK recovery pre-commit observation is unexpected, repeated or out of order")
	}
	if request != (apkNativeHookPacket{apkNativeHandoffSchema, h.record.PlanSHA256, h.digest, apkRecoveryPreCommitPhase, "request"}) || credentials == nil || int64(credentials.Uid) != int64(os.Geteuid()) || int64(credentials.Gid) != int64(os.Getegid()) {
		return errors.New("APK recovery observation request differs from approved handoff")
	}
	plan, source, original, err := loadAPKRecoveryPreCommitAuthority(h.directory, h.record)
	if err != nil {
		return err
	}
	helper, err := observeAPKNativeProcess(ctx, int(credentials.Pid))
	if err != nil {
		return err
	}
	native, err := observeAPKNativeProcess(ctx, child.PID)
	if err != nil {
		return err
	}
	if native != child || child.ParentPID != h.record.Coordinator.PID || helper.ParentPID != child.PID || helper.Executable != source {
		return errors.New("APK recovery observer is not the exact original CLI under the live native child")
	}
	if err := verifyAPKNativeHandoffAuthority(h.directory, h.record.PlanSHA256, h.record.ApprovalSHA256, true); err != nil {
		return err
	}
	if err := h.Revalidate(ctx); err != nil {
		return err
	}
	// The retained callback includes original source/archive bytes and every held
	// owner, helper, launcher and policy capability. No new backup is created.
	if err := h.revalidateRecoveryObserver(ctx, child, helper); err != nil {
		return err
	}
	_, currentSource, currentOriginal, err := loadAPKRecoveryPreCommitAuthority(h.directory, h.record)
	if err != nil || currentSource != source || !bytes.Equal(currentOriginal, original) {
		return errors.Join(errors.New("APK recovery evidence changed during observation"), err)
	}
	if err := h.Revalidate(ctx); err != nil {
		return err
	}
	again, err := observeAPKNativeProcess(ctx, helper.PID)
	if err != nil || again != helper {
		return errors.New("APK recovery source process changed during observation")
	}
	native, err = observeAPKNativeProcess(ctx, child.PID)
	if err != nil || native != child {
		return errors.New("APK native child changed during recovery observation")
	}
	named, err := os.Lstat(filepath.Join(h.host, "opt/syswarden/bin/syswarden-cli"))
	if err != nil || !named.Mode().IsRegular() || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != source.Identity {
		return errors.New("APK recovery source name changed before authorization")
	}
	proof := &apkRecoveryPreCommitObservation{Acknowledgment: apkNativeHookAcknowledgment{Request: request, Native: native, Helper: helper}, OriginalRuntimeSHA256: apkTransitionDigest(original)}
	if err := verifyAPKRecoveryPreCommitObservation(plan, h.record, proof, child, h.digest, func() ([]byte, error) { return original, nil }); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	h.recoveryPreCommit = proof
	request.Status = "continue"
	return writeAPKHookPacket(conn, request)
}

// ObserveAPKRecoveryPayload is the fixed read-only branch of APK retention.
// Absence selects ordinary debt admission; a present but invalid dispatcher
// refuses. Only the original live coordinator can authorize an observation.
func ObserveAPKRecoveryPayload(ctx context.Context) (string, bool, error) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		return "", false, errors.New("APK recovery observation requires root custody")
	}
	return observeAPKRecoveryPayloadAt(ctx, "/")
}

func observeAPKRecoveryPayloadAt(ctx context.Context, host string) (path string, coordinated bool, result error) {
	if ctx == nil {
		return "", false, errors.New("APK recovery observation requires a context")
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	parent, err := openAPKTransitionRoot(filepath.Join(host, apkTransitionRoot), false)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(parent)) }()
	active, err := readAPKNativeHookMode(parent.root, "active-hook", 0700)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	const marker = " --execution-plan "
	_, suffix, ok := strings.Cut(string(active.Content), marker)
	if !ok || len(suffix) < 64 {
		return "", false, errors.New("APK recovery dispatcher is malformed")
	}
	digest := suffix[:64]
	expected, err := apkTransitionGateBytes(digest)
	if err != nil || !bytes.Equal(active.Content, expected) {
		return "", false, errors.New("APK recovery dispatcher is not the exact compiled gate")
	}
	if err := runAPKTransitionHookClientAt(ctx, host, digest, apkRecoveryPreCommitPhase); err != nil {
		return "", false, err
	}
	again, err := readAPKNativeHookMode(parent.root, "active-hook", 0700)
	if err != nil || !reflect.DeepEqual(again, active) {
		return "", false, errors.New("APK recovery dispatcher changed during authorization")
	}
	return filepath.Join(host, apkTransitionRoot, "execution-"+digest, "original-runtime"), true, ctx.Err()
}

// The v2 record distinguishes a missing new obligation from actual legacy
// records. Packet schemas and the four authoritative acknowledgments stay v1.
func validAPKNativeHandoffRecord(record apkNativeHandoffRecord) bool {
	return record.Schema == apkNativeHandoffSchemaV2 || record.Schema == apkNativeHandoffSchema && !record.RecoveryPreCommitRequired
}

func verifyAPKRecoveryPreCommitObligation(plan apkExecutionPlan, handoff apkNativeHandoffRecord) error {
	if !validAPKNativeHandoffRecord(handoff) || plan.RecoveryPreCommitRequired != handoff.RecoveryPreCommitRequired {
		return errors.New("APK recovery obligation changed between plan and handoff")
	}
	if handoff.Schema == apkNativeHandoffSchemaV2 {
		raw, err := apkExecutionJSON(plan.NativeHooks)
		if err != nil || apkTransitionDigest(raw) != plan.NativeHooksSHA256 {
			return errors.New("APK v2 source hook inventory binding changed")
		}
		required, err := apkRecoveryPreCommitRequired(plan.NativeHooks)
		if err != nil || required != plan.RecoveryPreCommitRequired {
			return errors.Join(errors.New("APK v2 handoff omitted its source recovery obligation"), err)
		}
	}
	return nil
}

func verifyAPKRecoveryPreCommitJournal(plan apkExecutionPlan, handoff apkNativeHandoffRecord, handoffSHA string, read func(string, int64) ([]byte, error)) error {
	if err := verifyAPKRecoveryPreCommitObligation(plan, handoff); err != nil {
		return err
	}
	raw, err := read("native-result.json", 16384)
	// Legacy launcher finalization did not require this additional read. Its
	// absent record grants no new observation; v2 always requires native result.
	if errors.Is(err, os.ErrNotExist) && handoff.Schema == apkNativeHandoffSchema {
		return nil
	}
	if err != nil {
		return err
	}
	var result apkNativeResultRecord
	if decodeAPKTransitionJSON(raw, &result) != nil || result.Schema != apkExecutionSchema || result.PlanSHA256 != handoff.PlanSHA256 || result.ApprovalSHA256 != handoff.ApprovalSHA256 || result.HandoffSHA256 != handoffSHA || !result.NativeExited {
		return errors.New("APK recovery finalization native result changed")
	}
	if !plan.RecoveryPreCommitRequired {
		return verifyAPKRecoveryPreCommitObservation(plan, handoff, result.RecoveryPreCommit, apkNativeProcess{}, handoffSHA, nil)
	}
	raw, err = read("native-child.json", 16384)
	if err != nil {
		return err
	}
	var child apkNativeProcess
	if decodeAPKTransitionJSON(raw, &child) != nil || child.PID <= 1 {
		return errors.New("APK recovery finalization native identity is malformed")
	}
	return verifyAPKRecoveryPreCommitObservation(plan, handoff, result.RecoveryPreCommit, child, handoffSHA, func() ([]byte, error) { return read("original-runtime.json", 1<<20) })
}

// Recheck held and named identities, membership and the retained payload
// digests against the original snapshot after the last large journal read.
func (custody *apkOriginalPayloadCustody) revalidateRecoveryNames(ctx context.Context) error {
	if custody == nil || custody.saved == nil || custody.execution == nil || ctx == nil {
		return errors.New("APK recovery retained custody is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := revalidateAPKOriginalAncestry(custody.ancestry); err != nil {
		return err
	}
	rootNames := []string{"bin", "signatures.json"}
	if _, ok := custody.snapshot.files["activation-contract-v1.json"]; ok {
		rootNames = append(rootNames, "activation-contract-v1.json")
	}
	sort.Strings(rootNames)
	actual, err := apkRecoveryNames(custody.saved)
	if err != nil || !reflect.DeepEqual(actual, rootNames) {
		return errors.New("APK recovery retained root membership changed")
	}
	bin, err := custody.saved.root.OpenRoot("bin")
	if err != nil {
		return err
	}
	names, readErr := apkRecoveryNames(&pinnedServiceDirectory{root: bin})
	opened, statErr := bin.Stat(".")
	identity, identityErr := exactRemovalArtifactIdentity(opened)
	closeErr := bin.Close()
	if readErr != nil || statErr != nil || identityErr != nil || closeErr != nil || identity != custody.snapshot.files["bin"] || !reflect.DeepEqual(names, []string{"syswarden-cli", "syswarden-core", "syswarden-tui"}) {
		return errors.Join(errors.New("APK recovery retained bin membership or identity changed"), readErr, statErr, identityErr, closeErr)
	}
	named, err := custody.execution.root.Lstat("original-runtime")
	namedID, namedErr := exactRemovalArtifactIdentity(named)
	held, heldErr := custody.saved.file.Stat()
	heldID, heldIdentityErr := exactRemovalArtifactIdentity(held)
	receipt, receiptErr := custody.execution.root.Lstat("original-runtime.json")
	receiptID, receiptIdentityErr := exactRemovalArtifactIdentity(receipt)
	if err != nil || namedErr != nil || heldErr != nil || heldIdentityErr != nil || receiptErr != nil || receiptIdentityErr != nil || namedID != custody.snapshot.directory || heldID != custody.snapshot.directory || receiptID != custody.receiptIdentity {
		return errors.New("APK recovery retained root or receipt identity changed")
	}
	if err := attestBoundPayloadFiles(ctx, custody.saved.root, custody.snapshot, nil); err != nil {
		return err
	}
	return custody.receiptUnchanged(ctx)
}
