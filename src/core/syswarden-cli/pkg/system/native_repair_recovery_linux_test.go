//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeRepairCancellationPublishesOnlyProvenUnattemptedApproval(t *testing.T) {
	for _, state := range []string{"exact", "helper", "armed", "started", "failed-result", "quarantine", "changed-execution", "update-approval", "different-recovery", "changed-policy", "false-authority", "cancelled"} {
		t.Run(state, func(t *testing.T) {
			directory := nativeRepairTestDirectory(t)
			execution := nativeRepairContractFixture()
			raw, err := apkExecutionJSON(execution)
			if err != nil {
				t.Fatal(err)
			}
			digest := apkTransitionDigest(raw)
			if err := writeAPKTransitionBytes(directory, "execution-plan.json", raw); err != nil {
				t.Fatal(err)
			}
			approval := nativeRepairApproval{"syswarden-native-repair-approval/v1", digest, nativeRepairApprovalPurpose}
			if err := nativeUpdateWrite(directory, "execution-approval.json", approval); err != nil {
				t.Fatal(err)
			}
			approved, err := apkExecutionJSON(approval)
			if err != nil {
				t.Fatal(err)
			}
			review := nativeRepairRecovery{"syswarden-native-repair-recovery/v1", digest, nativeRepairRecoveryPurpose, "cancel-unattempted-approval", execution.Source.Observation, execution.Registration, map[string]string{"execution-plan.json": digest, "execution-approval.json": apkTransitionDigest(approved)}, true}
			switch state {
			case "changed-policy":
				review.Observation.HostSHA256 = strings.Repeat("e", 64)
			case "false-authority":
				review.ActivationAuthorityUnchanged = false
			}
			if err := nativeUpdateWrite(directory, "recovery-approval.json", review); err != nil {
				t.Fatal(err)
			}
			marker := map[string]string{"helper": nativeRepairHelper, "armed": "armed.json", "started": "native-started.json", "failed-result": "native-result.json", "quarantine": ".repair-retiring-foreign"}[state]
			if marker != "" {
				if err := os.WriteFile(filepath.Join(directory.file.Name(), marker), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch state {
			case "changed-execution":
				if err := os.WriteFile(filepath.Join(directory.file.Name(), "execution-plan.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "update-approval":
				if err := os.WriteFile(filepath.Join(directory.file.Name(), "execution-approval.json"), []byte("{\"schema\":\"syswarden-native-update-approval/v1\"}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "different-recovery":
				review.Purpose = "retry-native"
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if state == "cancelled" {
				cancel()
			}
			err = publishNativeRepairCancellation(ctx, directory, digest, execution, review)
			if (err == nil) != (state == "exact") {
				t.Fatal("incorrect cancellation publication", state, err)
			}
			_, statErr := directory.root.Lstat("recovery-closed.json")
			if state == "exact" {
				if statErr != nil {
					t.Fatal("exact cancellation closure missing", statErr)
				}
				var closed nativeRepairCancelled
				if _, err := nativeUpdateRead(directory, "recovery-closed.json", &closed); err != nil || closed.ExecutionSHA256 != digest || !closed.ActivationAuthorityUnchanged {
					t.Fatal("cancellation did not bind exact execution", err)
				}
				if err := publishNativeRepairCancellation(ctx, directory, digest, execution, review); err == nil {
					t.Fatal("closed cancellation replayed")
				}
			} else if !os.IsNotExist(statErr) {
				t.Fatal("refused cancellation published closure", statErr)
			}
			if state == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled publication continued", err)
			}
		})
	}
}

func TestNativeRepairRecoveryInventoryRefusesUncertainAttempts(t *testing.T) {
	for _, state := range []string{"unattempted", "unattempted-approved", "helper-without-result", "armed-without-result", "manager-without-result", "incomplete-positive", "positive", "positive-approved", "positive-observed", "positive-quarantine", "positive-closed"} {
		t.Run(state, func(t *testing.T) {
			directory := nativeRepairTestDirectory(t)
			positive := strings.HasPrefix(state, "positive") || state == "incomplete-positive"
			names := []string{"execution-plan.json", "execution-approval.json"}
			if positive {
				names = append(names, nativeRepairHelper, "armed.json", "native-started.json", "native-result.json", "native-output.log")
				for _, phase := range nativeRepairPhases(false) {
					if state != "incomplete-positive" || phase != "post-install" {
						names = append(names, "native-hook-"+phase+".json")
					}
				}
			}
			switch state {
			case "helper-without-result":
				names = append(names, nativeRepairHelper)
			case "armed-without-result":
				names = append(names, "armed.json")
			case "manager-without-result":
				names = append(names, "native-started.json")
			case "unattempted-approved", "positive-approved":
				names = append(names, "recovery-approval.json")
			case "positive-observed":
				names = append(names, "observed.json", "registration.json", "resources-closed.json")
			case "positive-quarantine":
				names = append(names, ".repair-retiring-unknown")
			case "positive-closed":
				names = append(names, "terminal-closed.json")
			}
			for _, name := range names {
				if err := os.WriteFile(filepath.Join(directory.file.Name(), name), []byte("fixture\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := nativeRepairRecoveryInventory(directory, positive, nativeRepairPhases(false))
			valid := state == "unattempted" || state == "unattempted-approved" || state == "positive" || state == "positive-approved" || state == "positive-observed"
			if (err == nil) != valid {
				t.Fatal("incorrect recovery effect inventory", state, err)
			}
		})
	}
}
