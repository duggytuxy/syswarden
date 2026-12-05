//go:build linux

package config

import (
	"bytes"
	"errors"
	"syscall"
)

const apkDebtRecoveryHandoffSchemaV2 = "syswarden-apk-native-handoff/v2"

func apkDebtRecoveryHandoffSchema(schema string) bool {
	return schema == apkDebtHandoffSchema || schema == apkDebtRecoveryHandoffSchemaV2
}

const apkDebtHistoricalRecoveryHookSHA256 = "c38eb138669360b3d664cc97c390ef5852964be64bc55991b5f664e586084522"
const apkDebtRecoveryHookSHA256 = "3bbcf99328b042cdd1cdd632eeee5603245d9a067e85828b7d9022849585680d"

// This evidence authenticates an observation of already retained original bytes.
// It is separate from the four native transition acknowledgments and grants no
// recovery, removal, activation or package mutation authority.
func apkDebtRecoveryPreCommitRequired(plan apkDebtExecutionPlan) (bool, error) {
	var hooks apkDebtNativeHookProposal
	if nativeDebtJSON(append(bytes.Clone(plan.NativeHooks), '\n'), &hooks) != nil || apkDebtJSONDigest(hooks) != plan.NativeHooksSHA256 {
		return false, errors.New("APK recovery pre-commit source hook proposal changed")
	}
	found := false
	for _, entry := range hooks.Entries {
		if entry.Path != "etc/apk/commit_hooks.d/syswarden-recovery" {
			continue
		}
		if found || entry.Absent || entry.LinkTarget != "" || entry.Identity.Mode != syscall.S_IFREG|0755 || entry.Identity.UID != 0 || entry.Identity.GID != 0 || entry.Identity.Links != 1 || entry.Identity.Size != int64(len(entry.Content)) || (nativeDebtDigest(entry.Content) != apkDebtRecoveryHookSHA256 && nativeDebtDigest(entry.Content) != apkDebtHistoricalRecoveryHookSHA256) {
			return false, errors.New("APK recovery pre-commit source hook is not the exact protected implementation")
		}
		found = true
	}
	return found, nil
}

func apkDebtRecoveryPreCommitSource(plan apkDebtExecutionPlan) (nativeDebtRuntimeFile, error) {
	var empty nativeDebtRuntimeFile
	required, err := apkDebtRecoveryPreCommitRequired(plan)
	if err != nil {
		return empty, err
	}
	if !required {
		return empty, errors.New("APK recovery pre-commit source hook is absent")
	}
	var original apkDebtOriginalPayload
	if nativeDebtJSON(append(bytes.Clone(plan.OriginalPayload), '\n'), &original) != nil || original.Schema != "syswarden-apk-original-runtime/v1" || original.Purpose != "retained-original-runtime-evidence-only" || apkDebtJSONDigest(original) != plan.OriginalPayloadSHA256 || !nativeDebtHex(original.PayloadSHA256) {
		return empty, errors.New("APK recovery pre-commit original proposal changed")
	}
	found := false
	for _, entry := range original.Files {
		if entry.Path != "bin/syswarden-cli" {
			continue
		}
		if found || !nativeDebtHex(entry.SHA256) || entry.Identity.Mode != syscall.S_IFREG|0750 || entry.Identity.UID != 0 || entry.Identity.GID != 0 || entry.Identity.Links != 1 {
			return empty, errors.New("APK recovery pre-commit original CLI evidence is invalid")
		}
		found = true
		empty = nativeDebtRuntimeFile{Identity: entry.Identity, SHA256: entry.SHA256}
	}
	if !found {
		return empty, errors.New("APK recovery pre-commit original CLI evidence is absent")
	}
	return empty, nil
}

func verifyAPKDebtRecoveryPreCommitObligation(plan apkDebtExecutionPlan, handoff apkDebtNativeHandoffRecord) error {
	if handoff.RecoveryPreCommitRequired != plan.RecoveryPreCommitRequired {
		return errors.New("APK recovery pre-commit requirement differs from its approved plan")
	}
	switch handoff.Schema {
	case apkDebtHandoffSchema:
		if plan.RecoveryPreCommitRequired {
			return errors.New("legacy APK handoff contains a prospective recovery pre-commit requirement")
		}
	case apkDebtRecoveryHandoffSchemaV2:
		required, err := apkDebtRecoveryPreCommitRequired(plan)
		if err != nil {
			return err
		}
		if required != plan.RecoveryPreCommitRequired {
			return errors.New("APK recovery pre-commit requirement differs from exact source hooks")
		}
	default:
		return errors.New("APK recovery pre-commit handoff schema is unknown")
	}
	return nil
}

func verifyAPKDebtRecoveryPreCommitRequirement(r *apkDebtReader, plan apkDebtExecutionPlan) error {
	if plan.RecoveryPreCommitRequired {
		if _, err := apkDebtRecoveryPreCommitSource(plan); err != nil {
			return err
		}
	}
	if !r.absent("native-handoff.json") {
		var handoff apkDebtNativeHandoffRecord
		if err := r.decode("native-handoff.json", &handoff); err != nil {
			return err
		}
		return verifyAPKDebtRecoveryPreCommitObligation(plan, handoff)
	}
	return nil
}

func verifyAPKDebtRecoveryPreCommit(r *apkDebtReader, digest string, plan apkDebtExecutionPlan, handoff apkDebtNativeHandoffRecord, child nativeDebtFenceProcess, observation *apkDebtRecoveryPreCommitObservation) error {
	if err := verifyAPKDebtRecoveryPreCommitObligation(plan, handoff); err != nil {
		return err
	}
	if !plan.RecoveryPreCommitRequired {
		// Sealed legacy plans and handoffs omitted both fields. Their existing
		// proof remains valid, but they cannot carry a prospective observation.
		if observation != nil {
			return errors.New("APK native result contains an unexpected recovery pre-commit observation")
		}
		return nil
	}
	if observation == nil {
		return errors.New("APK native result omits its required recovery pre-commit observation")
	}
	original, err := apkDebtRecoveryPreCommitSource(plan)
	if err != nil {
		return err
	}
	ack := observation.Acknowledgment
	if ack.Request != (apkDebtNativeHookPacket{apkDebtHandoffSchema, digest, r.digest("native-handoff.json"), "recovery-pre-commit", "request"}) || ack.DatabaseSHA256 != "" || ack.Native != child || ack.Helper.PID <= 1 || ack.Helper.ParentPID != child.PID || ack.Helper.Start == 0 || ack.Helper.Executable != original {
		return errors.New("APK recovery pre-commit observation differs from its exact native child or original CLI")
	}
	var record apkDebtOriginalRecord
	if err := r.decode("original-runtime.json", &record); err != nil {
		return err
	}
	if observation.OriginalRuntimeSHA256 != r.digest("original-runtime.json") {
		return errors.New("APK recovery pre-commit retained receipt digest changed")
	}
	// The shared verifier binds schema, original proposal, payload digest and
	// recovery_authorized=false, then authenticates every retained file and
	// directory. The outer admission repeats it after all later record reads.
	return verifyAPKDebtOriginalRetained(r, plan)
}
