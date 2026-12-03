//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
)

// This reader accepts only the separately approved retirement of exact gate
// publication, with no source exclusion, native dispatch or launcher effects.
// The ordinary activation preflight also requires both gate names and all
// owned retirement quarantine names to be absent on the current host.
func validateAPKPreExclusionClosure(directory *pinnedServiceDirectory, digest string) (result error) {
	journal, err := captureAPKRecoveryJournal(context.Background(), directory, false)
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
	if err := apkPreExclusionUnattempted(directory); err != nil {
		return err
	}
	raw, err := readAPKTransitionBytes(directory, "pre-exclusion-closed.json", 32768)
	if err != nil {
		return errors.Join(errors.New("APK gate publication still requires exact pre-exclusion recovery"), err)
	}
	var closed nativeUpdateSourceRestorationClosed
	if decodeAPKTransitionJSON(raw, &closed) != nil || closed.Schema != apkGatePublicationSchema || closed.ExecutionSHA256 != digest || closed.Action != apkPreExclusionAction {
		return errors.New("APK pre-exclusion closure differs from its execution")
	}
	evidence := journal.original
	reviewRaw, err := readAPKTransitionBytes(directory, "pre-exclusion-approval.json", 32768)
	if err != nil {
		return err
	}
	var review apkPreExclusionReview
	if decodeAPKTransitionJSON(reviewRaw, &review) != nil || review.Schema != apkGatePublicationSchema || review.ExecutionSHA256 != digest || review.Action != apkPreExclusionAction || !reflect.DeepEqual(review.Evidence, evidence) {
		return errors.New("APK pre-exclusion closure differs from independently reviewed evidence")
	}
	if !reflect.DeepEqual(review.EvidenceIdentities, journal.EvidenceIdentities()) {
		return errors.New("APK recovery review original evidence identity changed")
	}
	planRaw, err := readAPKTransitionBytes(directory, "execution-plan.json", 1<<20)
	if err != nil {
		return err
	}
	var plan apkExecutionPlan
	if decodeAPKTransitionJSON(planRaw, &plan) != nil || apkTransitionDigest(planRaw) != digest || plan.Schema != apkExecutionSchema || plan.SourceExecutableFence != nativeHistoricalExecutionFence || plan.ProductAccepted || review.PreparationSHA256 != plan.PreparationSHA256 || evidence[apkExecutionHelper] != plan.CandidateCLISHA256 {
		return errors.New("APK pre-exclusion execution or retained helper binding changed")
	}
	retained, err = reopenAPKOriginalPayloadAt(context.Background(), "/", directory.file.Name(), plan.OriginalPayload, plan.OriginalPayloadSHA256)
	if err != nil {
		return err
	}
	original, err := apkHistoricalOriginalCLI(plan)
	if err != nil || original != review.Original {
		return errors.Join(errors.New("APK pre-exclusion review differs from original source payload"), err)
	}
	approvalRaw, err := readAPKTransitionBytes(directory, "execution-approval.json", 4096)
	if err != nil {
		return err
	}
	var approval apkExecutionApproval
	if decodeAPKTransitionJSON(approvalRaw, &approval) != nil || approval != (apkExecutionApproval{apkExecutionSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256}) {
		return errors.New("APK pre-exclusion closure lacks original execution approval")
	}
	publication, publicationRaw, err := readAPKPreExclusionPublication(directory, digest, plan, approvalRaw)
	if err != nil {
		return err
	}
	publicationSHA := apkTransitionDigest(publicationRaw)
	body, err := apkTransitionGateBytes(digest)
	if err != nil {
		return err
	}
	gateRaw, err := readAPKTransitionBytes(directory, "native-gate-intent.json", 4096)
	if err != nil {
		return err
	}
	var gateIntent struct {
		PlanSHA256 string `json:"plan_sha256"`
		BodySHA256 string `json:"body_sha256"`
	}
	if decodeAPKTransitionJSON(gateRaw, &gateIntent) != nil || gateIntent.PlanSHA256 != digest || gateIntent.BodySHA256 != apkTransitionDigest(body) {
		return errors.New("APK pre-exclusion original gate intent changed")
	}
	if err := validateAPKHistoricalUnattemptedEvents(directory, digest, apkTransitionDigest(approvalRaw), evidence["native-handoff.json"], plan, original); err != nil {
		return err
	}
	evidence["pre-exclusion-approval.json"] = apkTransitionDigest(reviewRaw)
	for _, publication := range []apkGatePublication{publication.Dispatcher, publication.Hook} {
		retiredName, absentName, err := apkPreExclusionGateRecordNames(publication.Name)
		if err != nil {
			return err
		}
		retiredRaw, retiredErr := readAPKTransitionBytes(directory, retiredName, 16384)
		absentRaw, absentErr := readAPKTransitionBytes(directory, absentName, 4096)
		if retiredErr == nil && absentErr == nil {
			return errors.New("APK pre-exclusion closure has contradictory gate outcomes")
		}
		if retiredErr != nil && !errors.Is(retiredErr, os.ErrNotExist) {
			return retiredErr
		}
		if absentErr != nil && !errors.Is(absentErr, os.ErrNotExist) {
			return absentErr
		}
		switch {
		case absentErr == nil:
			var absent apkPreExclusionAbsentGate
			if decodeAPKTransitionJSON(absentRaw, &absent) != nil || absent != (apkPreExclusionAbsentGate{apkGatePublicationSchema, publicationSHA, publication.Name}) {
				return errors.New("APK pre-exclusion closure has an unrelated gate absence witness")
			}
			evidence[absentName] = apkTransitionDigest(absentRaw)
		case retiredErr == nil:
			var retired apkTerminalGateRetirement
			if decodeAPKTransitionJSON(retiredRaw, &retired) != nil || retired.Schema != apkExecutionSchema || retired.Name != publication.Name || !apkLauncherSameParent(retired.Parent, publication.Parent) || !safeAssetName(retired.Quarantine) || !strings.HasPrefix(retired.Quarantine, ".syswarden-apk-retired-") || len(retired.Quarantine) > 128 || !matchAPKGatePublication(retired.Original, publication.Birth, publication) {
				return errors.New("APK pre-exclusion closure has an unrelated inode retirement witness")
			}
			evidence[retiredName] = apkTransitionDigest(retiredRaw)
		default:
			return errors.New("APK pre-exclusion closure lacks a positive outcome for each gate")
		}
	}
	if !reflect.DeepEqual(evidence, closed.Records) {
		return errors.New("APK pre-exclusion closure does not bind all original and recovery records")
	}
	return nil
}
