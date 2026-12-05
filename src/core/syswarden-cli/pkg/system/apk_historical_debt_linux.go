//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

// A crash between the two owned gate retirements and positive restoration
// closure must not silently release new candidate writers. Historical source
// execution remains held by O_RDWR until this separate closure is durable.
func preflightAPKHistoricalRestorationAt(ctx context.Context, host string) (result error) {
	root, err := openExistingPinnedServiceDirectory(filepath.Join(host, strings.TrimPrefix(apkTransitionRoot, "/")))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(root)) }()
	file, err := root.root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := file.Readdirnames(1025)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 1024 {
		return errors.New("APK historical restoration inventory exceeds its bound")
	}
	for _, name := range names {
		if !strings.HasPrefix(name, "execution-") {
			continue
		}
		digest := strings.TrimPrefix(name, "execution-")
		if !validSHA256(digest) {
			return errors.New("APK historical execution directory has invalid identity")
		}
		directory, err := openExistingPinnedServiceDirectory(filepath.Join(root.root.Name(), name))
		if err != nil {
			return err
		}
		checkErr := func() error {
			if _, err := directory.root.Lstat("source-fence-intent.json"); errors.Is(err, os.ErrNotExist) {
				if _, publicationErr := directory.root.Lstat("native-gate-publication.json"); errors.Is(publicationErr, os.ErrNotExist) {
					return nil
				} else if publicationErr != nil {
					return publicationErr
				}
				return validateAPKPreExclusionClosure(directory, digest)
			} else if err != nil {
				return err
			}
			if _, err := directory.root.Lstat("native-started.json"); err == nil {
				// The ordinary completed-native reader still checks launcher lineage and
				// every terminal resource. A missing native closure is never restoration.
				raw, err := readAPKTransitionBytes(directory, "terminal-closed.json", 4096)
				var closed apkTerminalClosureRecord
				if err != nil || decodeAPKTransitionJSON(raw, &closed) != nil || closed.Schema != apkExecutionSchema || closed.PlanSHA256 != digest {
					return errors.Join(errors.New("historical APK native result still requires independent terminal closure"), err)
				}
				return nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return validateAPKHistoricalRestorationClosure(directory, digest)
		}()
		if err := errors.Join(checkErr, closeAPKExecutionDirectory(directory), ctx.Err()); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func validateAPKHistoricalRestorationClosure(directory *pinnedServiceDirectory, digest string) (result error) {
	journal, err := captureAPKRecoveryJournal(context.Background(), directory, true)
	if err != nil {
		return err
	}
	var retained *apkOriginalPayloadCustody
	defer func() {
		result = errors.Join(result, journal.Revalidate(context.Background()))
		if retained != nil {
			result = errors.Join(result, retained.RevalidateRetained(context.Background()), retained.Close())
		}
		result = errors.Join(result, journal.RevalidateNames(context.Background()), journal.Close())
	}()
	if err := apkHistoricalUnattempted(directory); err != nil {
		return err
	}
	raw, err := readAPKTransitionBytes(directory, "source-restoration-closed.json", 32768)
	if err != nil {
		return errors.Join(errors.New("historical APK source remains fenced or its restoration is not closed"), err)
	}
	var closed nativeUpdateSourceRestorationClosed
	if decodeAPKTransitionJSON(raw, &closed) != nil || closed.Schema != "syswarden-apk-source-restoration-closed/v1" || closed.ExecutionSHA256 != digest || closed.Action != apkHistoricalRestorationAction {
		return errors.New("APK source restoration closure is invalid")
	}
	evidence := journal.original
	reviewRaw, err := readAPKTransitionBytes(directory, "source-restoration-approval.json", 32768)
	if err != nil {
		return err
	}
	var review apkHistoricalRestorationReview
	if decodeAPKTransitionJSON(reviewRaw, &review) != nil || review.Schema != "syswarden-apk-source-restoration-review/v1" || review.ExecutionSHA256 != digest || review.Action != apkHistoricalRestorationAction || !reflect.DeepEqual(review.Evidence, evidence) {
		return errors.New("APK source closure differs from independently reviewed evidence")
	}
	if (len(review.EvidenceIdentities) != 0 || evidence["native-gate-publication.json"] != "") && !reflect.DeepEqual(review.EvidenceIdentities, journal.EvidenceIdentities()) {
		return errors.New("APK recovery review original evidence identity changed")
	}
	planRaw, err := readAPKTransitionBytes(directory, "execution-plan.json", 1<<20)
	if err != nil {
		return err
	}
	var plan apkExecutionPlan
	if decodeAPKTransitionJSON(planRaw, &plan) != nil || apkTransitionDigest(planRaw) != digest || plan.SourceExecutableFence != nativeHistoricalExecutionFence || review.PreparationSHA256 != plan.PreparationSHA256 || plan.ProductAccepted {
		return errors.New("APK restored source execution binding changed")
	}
	retained, err = reopenAPKOriginalPayloadAt(context.Background(), "/", directory.file.Name(), plan.OriginalPayload, plan.OriginalPayloadSHA256)
	if err != nil {
		return err
	}
	original, err := apkHistoricalOriginalCLI(plan)
	if err != nil || original != review.Original {
		return errors.Join(errors.New("APK source restoration review differs from authenticated original payload"), err)
	}
	approvalRaw, err := readAPKTransitionBytes(directory, "execution-approval.json", 4096)
	if err != nil {
		return err
	}
	var approval apkExecutionApproval
	if decodeAPKTransitionJSON(approvalRaw, &approval) != nil || approval != (apkExecutionApproval{apkExecutionSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256}) {
		return errors.New("APK restored source lacks original execution approval")
	}
	handoffRaw, err := readAPKTransitionBytes(directory, "native-handoff.json", 16384)
	if err != nil {
		return err
	}
	var handoff apkNativeHandoffRecord
	if decodeAPKTransitionJSON(handoffRaw, &handoff) != nil || !validAPKNativeHandoffRecord(handoff) || handoff.PlanSHA256 != digest || handoff.ApprovalSHA256 != apkTransitionDigest(approvalRaw) || handoff.Helper.SHA256 != plan.CandidateCLISHA256 || evidence[apkExecutionHelper] != plan.CandidateCLISHA256 {
		return errors.New("APK restored source native handoff differs from original approval")
	}
	if err := verifyAPKRecoveryPreCommitObligation(plan, handoff); err != nil {
		return err
	}
	if err := validateAPKOptionalGatePublication(directory, digest, plan, approvalRaw); err != nil {
		return err
	}
	body, err := apkTransitionGateBytes(digest)
	if err != nil {
		return err
	}
	if !bytes.Equal(handoff.Hook.Content, body) || !bytes.Equal(handoff.Active.Content, body) {
		return errors.New("APK restored source gates differ from the compiled contract")
	}
	gateRaw, err := readAPKTransitionBytes(directory, "native-gate-intent.json", 4096)
	if err != nil {
		return err
	}
	var gate struct {
		PlanSHA256 string `json:"plan_sha256"`
		BodySHA256 string `json:"body_sha256"`
	}
	if decodeAPKTransitionJSON(gateRaw, &gate) != nil || gate.PlanSHA256 != digest || gate.BodySHA256 != apkTransitionDigest(body) {
		return errors.New("APK restored source gate intent is invalid")
	}
	intentRaw, err := readAPKTransitionBytes(directory, "source-fence-intent.json", 16384)
	if err != nil {
		return err
	}
	var intent apkHistoricalFenceIntent
	if decodeAPKTransitionJSON(intentRaw, &intent) != nil || intent.Schema != "syswarden-apk-source-fence-intent/v1" || intent.ExecutionSHA256 != digest || intent.Coordinator != handoff.Coordinator || intent.HandoffSHA256 != apkTransitionDigest(handoffRaw) || intent.Fence.Schema != "syswarden-native-executable-fence/v1" || intent.Fence.Original != review.Original || intent.Fence.Contract != nativeHistoricalExecutionFence || intent.Fence.Path != qualificationPackageCLIPath || intent.Fence.FencedMode != review.Original.Identity.Mode&^0111 {
		return errors.New("APK source closure lost the original executable intent")
	}
	if err := validateAPKHistoricalUnattemptedEvents(directory, digest, apkTransitionDigest(approvalRaw), apkTransitionDigest(handoffRaw), plan, original); err != nil {
		return err
	}
	restoredRaw, err := readAPKTransitionBytes(directory, "source-restored.json", 16384)
	if err != nil {
		return err
	}
	var restored apkHistoricalRestored
	if decodeAPKTransitionJSON(restoredRaw, &restored) != nil || restored.Schema != "syswarden-apk-source-restored/v1" || restored.ExecutionSHA256 != digest || restored.ApprovalSHA256 != apkTransitionDigest(reviewRaw) || restored.Original != review.Original {
		return errors.New("APK source restoration has no exact permission witness")
	}
	normalized := restored.Restored
	normalized.Identity.ChangedSec = restored.Original.Identity.ChangedSec
	normalized.Identity.ChangedNS = restored.Original.Identity.ChangedNS
	if normalized != restored.Original {
		return errors.New("APK source restoration changed more than original execute permissions")
	}
	for _, name := range []string{"source-restoration-approval.json", "source-restored.json", "source-retire-dispatcher.json", "source-retire-gate.json"} {
		raw, err := readAPKTransitionBytes(directory, name, 32768)
		if err != nil {
			return err
		}
		evidence[name] = apkTransitionDigest(raw)
	}
	if !reflect.DeepEqual(closed.Records, evidence) {
		return errors.New("APK source restoration closure does not bind its complete evidence")
	}
	return nil
}
