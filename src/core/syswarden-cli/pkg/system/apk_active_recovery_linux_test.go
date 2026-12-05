//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPKActiveRecoveryClosesOnlyWitnessedPayloadAndRetainsOriginalCore(t *testing.T) {
	for _, scenario := range []string{"success", "execution-is-not-recovery", "core-restart", "host-drift", "witness-drift", "missing-result", "wrong-mode-record", "source-alive", "close-failure"} {
		t.Run(scenario, func(t *testing.T) {
			fixture, _ := apkTerminalCompleteFixtureWithSetup(t, func(_ *authenticatedAPKCandidate, services *apkTransitionServices) { apkActiveTestSource(t, services) })
			var leases []*apkInactiveTestLease
			changed := false
			open := func(ctx context.Context, prepared *verifiedPreparedAPKTransition, digest string) (*apkInactiveCustody, error) {
				services, held, observed := apkActiveTestCustodyServices(t, prepared)
				observed.activeProtection.Core.Executable.Identity.Links = 0
				observed.activeProtection.Core.Executable.Identity.ChangedSec++
				if changed {
					switch scenario {
					case "core-restart":
						observed.activeProtection.Core.Start++
					case "host-drift":
						observed.hostSHA256 = strings.Repeat("b", 64)
					case "witness-drift":
						observed.binding.AppliedWitnessSHA256 = strings.Repeat("b", 64)
					}
				}
				process := func(ctx context.Context, original nativeActivationBindingPlan, candidate NativeActivationCandidate, handoff apkNativeHandoffRecord) (func(context.Context, bool) error, error) {
					if !original.validPublicationBinding(candidate) || handoff.PlanSHA256 != digest {
						return nil, errors.New("incomplete original recovery source")
					}
					return func(ctx context.Context, replaced bool) error {
						if !replaced || changed && scenario == "source-alive" {
							return errors.New("original coordinator is not independently absent")
						}
						return ctx.Err()
					}, ctx.Err()
				}
				owner, err := openAPKPreservationRecoveryCustody(ctx, prepared, digest, services, process, true)
				if *held != nil {
					leases = append(leases, *held)
					if changed && scenario == "close-failure" {
						(*held).closeErr = errors.New("active recovery close failed")
					}
				}
				return owner, err
			}
			digest := fixture.review.PlanSHA256
			review, err := recoverAPKPreservationTransition(t.Context(), digest, "", fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, open, true)
			if err != nil {
				t.Fatal(err)
			}
			assertAPKExecutionState(t, fixture, "terminal-closed", false)
			assertAPKExecutionState(t, fixture, "active-recovery-approval", false)
			var record apkInactiveRecoveryReview
			if decodeAPKTransitionJSON(review, &record) != nil || record.Schema != "syswarden-apk-active-recovery/v1" || !strings.Contains(record.Action, "runtime-activation-pending") {
				t.Fatal("active review lost pending runtime disposition")
			}
			approval := apkTransitionDigest(review)
			changed = true
			switch scenario {
			case "execution-is-not-recovery":
				approval = digest
			case "missing-result":
				if err := os.Remove(filepath.Join(fixture.review.Directory, "native-result.json")); err != nil {
					t.Fatal(err)
				}
			case "wrong-mode-record":
				if err := os.WriteFile(filepath.Join(fixture.review.Directory, apkInactiveRecoveryApproval), review, 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, err = recoverAPKPreservationTransition(t.Context(), digest, approval, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, open, true)
			if (err == nil) != (scenario == "success") {
				t.Fatal("active recovery accepted incomplete original preservation", err)
			}
			if fixture.calls != 1 {
				t.Fatal("recovery replayed native effects")
			}
			for _, held := range leases {
				if held.closes != 1 {
					t.Fatal("recovery leaked publication custody")
				}
			}
			assertAPKExecutionState(t, fixture, "terminal-closed", scenario == "success")
			if scenario == "success" {
				actual, err := os.ReadFile(filepath.Join(fixture.review.Directory, apkActiveRecoveryApproval))
				if err != nil || !bytes.Equal(actual, review) {
					t.Fatal("active recovery approval changed", err)
				}
				if err := preflightAPKConfigurationActivationAt(t.Context(), fixture.services.hostRoot); err != nil {
					t.Fatal("active recovered lineage cannot be independently consumed", err)
				}
			}
		})
	}
}

func TestAPKRecoveryModeCannotBeChangedByRecordNameOrSchema(t *testing.T) {
	for _, active := range []bool{false, true} {
		plan := apkExecutionPlan{RuntimeActivationPending: active, PreparationSHA256: strings.Repeat("a", 64), EffectPlanSHA256: strings.Repeat("b", 64)}
		wrongName := apkRecoveryApprovalName(!active)
		read := func(name string, _ int64) ([]byte, error) {
			if name == wrongName {
				return []byte("{}\n"), nil
			}
			return nil, os.ErrNotExist
		}
		if _, err := readAPKPreservationRecoveryApproval(plan, read); err == nil {
			t.Fatal("opposite lifecycle record accepted")
		}
		schema, action := apkRecoveryContract(!active)
		wrong := apkInactiveRecoveryReview{Schema: schema, Action: action, ExecutionSHA256: strings.Repeat("c", 64), PreparationSHA256: plan.PreparationSHA256, EffectSHA256: plan.EffectPlanSHA256}
		raw, err := apkExecutionJSON(wrong)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateAPKInactiveRecoveryApproval(raw, wrong.ExecutionSHA256, plan, read); err == nil {
			t.Fatal("opposite lifecycle schema accepted")
		}
	}
}

func TestActiveAPKOperatorRefusesIncompleteExplicitSelections(t *testing.T) {
	if _, _, err := activeAPKOperator(t.Context(), nil); err == nil {
		t.Fatal("missing independent firewall observer accepted")
	}
	if err := PrepareActiveAPKUpdate(t.Context(), "/private/bundle", "", nil); err == nil {
		t.Fatal("partial offline selection accepted")
	}
	if _, err := ReviewActiveAPKUpdate(t.Context(), "invalid", nil); err == nil {
		t.Fatal("invalid preparation accepted")
	}
	if _, err := ApplyActiveAPKUpdate(t.Context(), "invalid", nil); err == nil {
		t.Fatal("invalid execution accepted")
	}
	if _, err := RecoverActiveAPKUpdate(t.Context(), strings.Repeat("a", 64), "invalid", nil); err == nil {
		t.Fatal("invalid recovery accepted")
	}
}
