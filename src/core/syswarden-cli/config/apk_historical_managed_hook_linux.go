//go:build linux

package config

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
)

const apkDebtHistoricalHookPublicationName = "historical-managed-hook-publication.json"

type apkDebtManagedHookParent struct {
	Absent bool             `json:"absent,omitempty"`
	Device uint64           `json:"device"`
	Inode  uint64           `json:"inode"`
	Mode   uint32           `json:"mode"`
	Birth  apkDebtGateBirth `json:"birth"`
}

type apkDebtHistoricalHookPublication struct {
	Schema                string                      `json:"schema"`
	ExecutionSHA256       string                      `json:"execution_sha256"`
	ResultSHA256          string                      `json:"native_result_sha256"`
	LauncherReceiptSHA256 string                      `json:"launcher_receipt_sha256"`
	Parent                apkDebtManagedHookParent    `json:"parent"`
	Native                apkDebtLauncherNativeRecord `json:"native"`
	Hook                  struct {
		SubmittedSHA256 string                     `json:"submission_attestation_sha256"`
		Attempts        int                        `json:"attempts"`
		AttemptSHA256   string                     `json:"attempt_sha256"`
		Linked          apkDebtTransitionHostEntry `json:"linked"`
	} `json:"hook"`
}

type apkDebtHistoricalHookAttempt struct {
	SubmittedSHA256 string                      `json:"submission_attestation_sha256"`
	Schema          string                      `json:"schema"`
	IntentSHA256    string                      `json:"intent_sha256"`
	Native          apkDebtLauncherNativeRecord `json:"native"`
	PreviousSHA256  string                      `json:"previous_sha256,omitempty"`
	Stage           apkDebtGatePublication      `json:"stage"`
}

func verifyAPKHistoricalManagedHookClosure(r *apkDebtReader, digest string, plan apkDebtExecutionPlan, launchers string) error {
	parent := plan.ManagedHookParent
	if parent == nil {
		return errors.New("APK managed hook receipt has no original historical parent")
	}
	var proof apkDebtHistoricalHookPublication
	if err := r.decode(apkDebtHistoricalHookPublicationName, &proof); err != nil {
		return err
	}
	hook := proof.Hook
	if proof.Schema != "syswarden-historical-apk-managed-hook-publication/v1" || proof.ExecutionSHA256 != digest || proof.ResultSHA256 != r.digest("native-result.json") ||
		proof.LauncherReceiptSHA256 != launchers || proof.Parent != *parent || proof.Native.Name != "syswarden" || !strings.HasPrefix(proof.Native.Version, "v5.") ||
		proof.Native.Checksum != plan.CandidateAPKChecksum || !nativeDebtHex(proof.Native.RecordSHA256) || hook.SubmittedSHA256 != proof.ResultSHA256 || hook.Attempts < 1 || hook.Attempts > 8 {
		return errors.New("APK managed hook publication differs from its authenticated execution")
	}
	db, err := r.read("native-post-commit-database.txt")
	if err != nil {
		return err
	}
	if len(plan.Arguments) < 7 || filepath.Base(plan.Arguments[6]) != "syswarden_"+strings.TrimPrefix(proof.Native.Version, "v")+"_x86_64.apk" {
		return errors.New("APK managed hook receipt differs from the original candidate package")
	}
	var targets apkDebtLauncherTargetProposal
	if len(plan.LauncherTargets) != 0 && nativeDebtJSON(append(bytes.Clone(plan.LauncherTargets), '\n'), &targets) != nil {
		return errors.New("APK historical launcher proposal changed")
	}
	found := false
	for _, block := range bytes.Split(bytes.TrimRight(db, "\n"), []byte("\n\n")) {
		fields := make(map[string]string, 4)
		directory := ""
		for line := range strings.SplitSeq(string(block), "\n") {
			key, value, ok := strings.Cut(line, ":")
			if targets.HistoricalOwnership != nil {
				if key == "F" {
					directory = value
				}
				if key == "R" && directory == "usr/local/bin" && (value == "syswarden" || value == "syswarden-tui") {
					return errors.New("APK historical launcher is still natively registered after transfer")
				}
			}
			if !ok || (key != "P" && key != "C" && key != "A" && key != "V") {
				continue
			}
			if _, duplicate := fields[key]; duplicate {
				return errors.New("APK hook native registration has duplicate metadata")
			}
			fields[key] = value
		}
		if fields["P"] != "syswarden" && fields["P"] != "syswarden-base" {
			continue
		}
		if found || fields["P"] != proof.Native.Name || fields["A"] != "x86_64" || fields["C"] != proof.Native.Checksum ||
			fields["V"] != strings.TrimPrefix(proof.Native.Version, "v")+"-r0" || nativeDebtDigest(block) != proof.Native.RecordSHA256 {
			return errors.New("APK managed hook receipt differs from the original native product")
		}
		found = true
	}
	if !found {
		return errors.New("APK hook receipt registration differs from the original native commit")
	}
	previous := ""
	for i := 1; i <= hook.Attempts; i++ {
		var a apkDebtHistoricalHookAttempt
		name := fmt.Sprintf("managed-hook-attempt-%d.json", i)
		if err := r.decode(name, &a); err != nil {
			return err
		}
		p := a.Stage
		id := p.Anonymous.Identity
		if a.Schema != "syswarden-apk-managed-recovery-hook/v1" || a.IntentSHA256 != digest || a.SubmittedSHA256 != proof.ResultSHA256 || a.Native != proof.Native || a.PreviousSHA256 != previous ||
			p.Name != "syswarden-recovery" || p.Anonymous.Path != p.Name || p.Anonymous.Absent || p.Anonymous.LinkTarget != "" || nativeDebtDigest(p.Anonymous.Content) != apkDebtRecoveryHookSHA256 ||
			p.Parent.Device != parent.Device || p.Parent.Inode != parent.Inode || p.Parent.Mode != parent.Mode || p.Parent.UID != r.uid || p.Parent.GID != r.gid ||
			id.Inode == 0 || id.Device != parent.Device || id.Mode != syscall.S_IFREG|0755 || id.UID != r.uid || id.GID != r.gid || id.Links != 0 || id.Size != int64(len(p.Anonymous.Content)) ||
			p.Birth.Seconds <= 0 || p.Birth.Nanoseconds >= 1e9 || i == hook.Attempts && !apkDebtMatchesPublication(hook.Linked, p) {
			return errors.New("APK managed hook publication lost its original anonymous inode evidence")
		}
		previous = r.digest(name)
	}
	armed, err := r.read("managed-hook-armed")
	if err != nil || previous != hook.AttemptSHA256 || string(armed) != previous+"\n" {
		return errors.Join(errors.New("APK managed hook arm or original receipt differs"), err)
	}
	return nil
}

func verifyAPKHistoricalHookWithdrawal(r *apkDebtReader) error {
	var withdrawal struct {
		Schema           string `json:"schema"`
		ReceiptSHA256    string `json:"receipt_sha256"`
		RetirementSHA256 string `json:"retirement_sha256"`
	}
	if err := r.decode("managed-hook-retirement.json", &withdrawal); err != nil {
		return err
	}
	if _, err := r.read("launcher-retirement.json"); err != nil {
		return err
	}
	if withdrawal.Schema != "syswarden-apk-managed-recovery-hook/v1" || withdrawal.ReceiptSHA256 != r.digest(apkDebtHistoricalHookPublicationName) || withdrawal.RetirementSHA256 != r.digest("launcher-retirement.json") {
		return errors.New("APK managed hook withdrawal differs from its original closure or removal barrier")
	}
	moved, err := r.read("managed-hook-quarantined")
	if err != nil || string(moved) != r.digest("managed-hook-retirement.json")+"\n" {
		return errors.Join(errors.New("APK managed hook withdrawal is incomplete"), err)
	}
	return nil
}
