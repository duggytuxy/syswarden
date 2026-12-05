//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic native receipts exercise the recovery admission and real locks.
// Process death, signed packages and actual APK hooks have separate lab gates.
func TestAPKInactiveRecoveryRequiresSeparateReviewAndRetainsExclusion(t *testing.T) {
	for _, scenario := range []string{"success", "execution-is-not-recovery-approval", "changed-review", "source-alive", "policy-drift", "host-drift", "lease-close", "candidate-drift", "missing-closure", "missing-ack", "failure-debt", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			f, _ := apkTerminalCompleteFixtureWithSetup(t, func(_ *authenticatedAPKCandidate, s *apkTransitionServices) { apkInactiveTestSource(t, s) })
			var leases []*apkInactiveTestLease
			processErr := error(nil)
			mutate := false
			factory := func(ctx context.Context, p *verifiedPreparedAPKTransition, digest string) (*apkInactiveCustody, error) {
				s, held, observation := apkInactiveTestCustodyServices(t, p)
				if mutate && scenario == "policy-drift" {
					observation.binding.PolicySHA256 = strings.Repeat("e", 64)
				}
				if mutate && scenario == "host-drift" {
					observation.hostSHA256 = strings.Repeat("e", 64)
				}
				process := func(ctx context.Context, original nativeActivationBindingPlan, candidate NativeActivationCandidate, handoff apkNativeHandoffRecord) (func(context.Context, bool) error, error) {
					if handoff.PlanSHA256 != digest || !original.validPublicationBinding(candidate) {
						return nil, errors.New("incomplete inert recovery identity")
					}
					return func(ctx context.Context, replaced bool) error {
						if !replaced {
							return errors.New("recovery reused execution authority")
						}
						return errors.Join(processErr, ctx.Err())
					}, ctx.Err()
				}
				owner, err := openAPKInactiveRecoveryCustody(ctx, p, digest, s, process)
				if *held != nil {
					leases = append(leases, *held)
					if err == nil {
						(*held).afterClose = func() error {
							if preflightAPKConfigurationActivationAt(t.Context(), f.services.hostRoot) == nil {
								return errors.New("activation opened before final resource closure")
							}
							return nil
						}
						if mutate && scenario == "lease-close" {
							(*held).closeErr = errors.New("inert recovery lease close failure")
						}
					}
				}
				return owner, err
			}
			digest := f.review.PlanSHA256
			review, err := recoverAPKInactiveTransition(t.Context(), digest, "", f.candidate.keys, f.candidate.attestInstalled, f.services, factory)
			if err != nil {
				t.Fatal(err)
			}
			assertAPKExecutionState(t, f, "terminal-closed", false)
			assertAPKExecutionState(t, f, "inactive-recovery-approval", false)
			if f.calls != 1 {
				t.Fatal("review replayed the native runner")
			}
			before, err := os.ReadFile(filepath.Join(f.review.Directory, "execution-approval.json"))
			if err != nil {
				t.Fatal(err)
			}
			approval := apkTransitionDigest(review)
			mutate = true
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch scenario {
			case "execution-is-not-recovery-approval":
				approval = digest
			case "changed-review":
				approval = strings.Repeat("a", 64)
			case "source-alive":
				processErr = errors.New("inert original coordinator remains alive")
			case "candidate-drift":
				if err := os.WriteFile(filepath.Join(f.services.hostRoot, "opt/syswarden/bin/syswarden-core"), []byte("changed inert payload\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-closure":
				if err := os.Remove(filepath.Join(f.review.Directory, "resources-closed.json")); err != nil {
					t.Fatal(err)
				}
			case "missing-ack":
				if err := os.Remove(filepath.Join(f.review.Directory, "native-hook-post-commit.json")); err != nil {
					t.Fatal(err)
				}
			case "failure-debt":
				if err := os.WriteFile(filepath.Join(f.review.Directory, "unresolved.json"), []byte("retained failure\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
			}
			_, err = recoverAPKInactiveTransition(ctx, digest, approval, f.candidate.keys, f.candidate.attestInstalled, f.services, factory)
			if (err == nil) != (scenario == "success") {
				t.Fatal("recovery admitted incomplete authority", err)
			}
			if f.calls != 1 {
				t.Fatal("recovery replayed APK")
			}
			for _, lease := range leases {
				if lease.closes != 1 {
					t.Fatal("recovery leaked or repeated lease closure", lease.closes)
				}
			}
			assertAPKExecutionState(t, f, "terminal-closed", scenario == "success")
			if scenario == "success" {
				if preflightAPKConfigurationActivationAt(t.Context(), f.services.hostRoot) != nil {
					t.Fatal("successful recovery left activation debt")
				}
				approved, err := os.ReadFile(filepath.Join(f.review.Directory, apkInactiveRecoveryApproval))
				if err != nil || !bytes.Equal(approved, review) {
					t.Fatal("distinct recovery approval was not retained", err)
				}
				if _, err := recoverAPKInactiveTransition(t.Context(), digest, approval, f.candidate.keys, f.candidate.attestInstalled, f.services, factory); err == nil {
					t.Fatal("closed recovery was replayed")
				}
			} else if preflightAPKConfigurationActivationAt(t.Context(), f.services.hostRoot) == nil {
				t.Fatal("failed recovery opened activation")
			}
			after, err := os.ReadFile(filepath.Join(f.review.Directory, "execution-approval.json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("recovery changed original approval", err)
			}
		})
	}
}

func TestAPKInactiveRecoveryCoordinatorAbsenceUsesKernelProcess(t *testing.T) {
	if err := requireAPKCoordinatorAbsent(t.Context(), os.Getpid()); err == nil {
		t.Fatal("current coordinator accepted as dead")
	}
	child := exec.Command("/bin/sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	if err := requireAPKCoordinatorAbsent(t.Context(), child.Process.Pid); err == nil {
		t.Fatal("live owned child accepted as absent")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	if err := requireAPKCoordinatorAbsent(t.Context(), child.Process.Pid); err != nil {
		t.Fatal("reaped owned child did not establish kernel absence", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := requireAPKCoordinatorAbsent(ctx, child.Process.Pid); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled observation accepted", err)
	}
	if err := requireAPKCoordinatorAbsent(t.Context(), 1); err == nil {
		t.Fatal("invalid original PID accepted")
	}
}

func TestAPKInactiveRecoveryProductionOwnerRefusesUnverifiedPreparation(t *testing.T) {
	observed := false
	factory := productionAPKInactiveRecoveryOwner(func(context.Context) (string, error) {
		observed = true
		return "", errors.New("unexpected host observation")
	})
	owner, err := factory(t.Context(), nil, strings.Repeat("a", 64))
	if err == nil || owner != nil || observed {
		t.Fatal("production recovery inspected a host without verified preparation", err)
	}
}

func TestAPKInactiveRecoveryClosureBindsSeparateApproval(t *testing.T) {
	for _, mutation := range []string{"missing", "changed", "noncanonical", "substitution", "native-output", "native-ack", "native-database", "native-evidence-substitution"} {
		t.Run(mutation, func(t *testing.T) {
			f, _ := apkTerminalCompleteFixtureWithSetup(t, func(_ *authenticatedAPKCandidate, s *apkTransitionServices) { apkInactiveTestSource(t, s) })
			factory := func(ctx context.Context, p *verifiedPreparedAPKTransition, digest string) (*apkInactiveCustody, error) {
				s, _, _ := apkInactiveTestCustodyServices(t, p)
				return openAPKInactiveRecoveryCustody(ctx, p, digest, s, func(ctx context.Context, _ nativeActivationBindingPlan, _ NativeActivationCandidate, _ apkNativeHandoffRecord) (func(context.Context, bool) error, error) {
					return func(ctx context.Context, _ bool) error { return ctx.Err() }, ctx.Err()
				})
			}
			review, err := recoverAPKInactiveTransition(t.Context(), f.review.PlanSHA256, "", f.candidate.keys, f.candidate.attestInstalled, f.services, factory)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := recoverAPKInactiveTransition(t.Context(), f.review.PlanSHA256, apkTransitionDigest(review), f.candidate.keys, f.candidate.attestInstalled, f.services, factory); err != nil {
				t.Fatal(err)
			}
			handle, err := inspectAPKLauncherLifecycleRemovalAt(t.Context(), f.services.hostRoot)
			if err != nil {
				t.Fatal(err)
			}
			defer handle.close()
			root, err := os.OpenRoot(f.review.Directory)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			path := apkInactiveRecoveryApproval
			switch mutation {
			case "missing":
				err = root.Remove(path)
			case "changed":
				err = root.WriteFile(path, []byte("{}\n"), 0600)
			case "noncanonical":
				err = root.WriteFile(path, append(review, '\n'), 0600)
			case "native-output", "native-ack", "native-database", "native-evidence-substitution":
				name := map[string]string{
					"native-output":                "native-output.txt",
					"native-ack":                   "native-hook-post-commit.json",
					"native-database":              "native-post-commit-database.txt",
					"native-evidence-substitution": "native-output.txt",
				}[mutation]
				path = name
				raw, readErr := root.ReadFile(path)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if mutation == "native-evidence-substitution" {
					err = root.Rename(path, path+".original")
				} else {
					raw = append(raw, '\n')
				}
				if err == nil {
					err = root.WriteFile(path, raw, 0600)
				}
			case "substitution":
				err = root.Rename(path, path+".original")
				if err == nil {
					err = root.WriteFile(path, review, 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := handle.revalidate(); err == nil {
				t.Fatal("changed recovery approval preserved removal authority")
			}
			if mutation != "substitution" && mutation != "native-evidence-substitution" && preflightAPKConfigurationActivationAt(t.Context(), f.services.hostRoot) == nil {
				t.Fatal("unbound recovery approval reopened activation")
			}
		})
	}
}

func TestAPKInactiveRecoveryEvidenceSetIsCompleteAndBounded(t *testing.T) {
	for _, scenario := range []string{"valid", "missing", "foreign", "invalid-digest", "changed", "read-error", "no-reader"} {
		t.Run(scenario, func(t *testing.T) {
			plan := apkExecutionPlan{PreparationSHA256: strings.Repeat("a", 64), EffectPlanSHA256: strings.Repeat("b", 64)}
			limits := apkInactiveRecoveryEvidenceLimits()
			records := make(map[string][]byte, len(limits))
			evidence := make(map[string]string, len(limits))
			for name := range limits {
				records[name] = []byte("inert retained evidence " + name)
				evidence[name] = apkTransitionDigest(records[name])
			}
			digest := evidence["execution-plan.json"]
			switch scenario {
			case "missing":
				delete(evidence, "native-output.txt")
			case "foreign":
				delete(evidence, "native-output.txt")
				evidence["foreign.txt"] = strings.Repeat("c", 64)
			case "invalid-digest":
				evidence["native-output.txt"] = "invalid"
			case "changed":
				records["native-output.txt"] = []byte("changed retained evidence")
			}
			raw, err := apkExecutionJSON(apkInactiveRecoveryReview{
				Schema: "syswarden-apk-inactive-recovery/v1", ExecutionSHA256: digest,
				PreparationSHA256: plan.PreparationSHA256, EffectSHA256: plan.EffectPlanSHA256,
				Evidence: evidence, Action: "finalize-witnessed-inactive-result-without-native-replay",
			})
			if err != nil {
				t.Fatal(err)
			}
			reads := make(map[string]int)
			read := func(name string, limit int64) ([]byte, error) {
				if limit != limits[name] || limit <= 0 {
					t.Fatal("unbounded or foreign evidence read", name, limit)
				}
				reads[name]++
				if scenario == "read-error" {
					return nil, errors.New("inert evidence read failure")
				}
				return records[name], nil
			}
			if scenario == "no-reader" {
				read = nil
			}
			err = validateAPKInactiveRecoveryApproval(raw, digest, plan, read)
			if scenario == "valid" {
				if err != nil || len(reads) != 17 {
					t.Fatal("complete recovery evidence rejected", err, len(reads))
				}
				for name, count := range reads {
					if count != 1 {
						t.Fatal("repeated evidence read", name, count)
					}
				}
			} else if err == nil {
				t.Fatal("incomplete or changed recovery evidence accepted")
			}
		})
	}
}

func apkRecoveryOriginalRuntimeFixture(t *testing.T, active, required bool) (*apkExecutionTestFixture, func(context.Context, *verifiedPreparedAPKTransition) (apkTerminalBoundary, error)) {
	t.Helper()
	return apkTerminalCompleteFixtureWithSetup(t, func(_ *authenticatedAPKCandidate, services *apkTransitionServices) {
		if active {
			apkActiveTestSource(t, services)
		} else {
			apkInactiveTestSource(t, services)
		}
		if required {
			path := filepath.Join(services.hostRoot, apkTransitionGateDirectory, "syswarden-recovery")
			if err := os.WriteFile(path, []byte(apkRecoveryHookSource), 0755); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
		}
	})
}

func TestAPKRecoveryApprovalOriginalRuntimeMembership(t *testing.T) {
	for _, tc := range []struct {
		name             string
		active, required bool
	}{{"inactive-legacy", false, false}, {"inactive-current", false, true}, {"active-legacy", true, false}, {"active-current", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			fixture, factory := apkRecoveryOriginalRuntimeFixture(t, tc.active, tc.required)
			authority, err := inspectAPKTerminalFixture(t.Context(), fixture, factory)
			if err != nil {
				t.Fatal(err)
			}
			defer authority.Close()
			raw, err := reviewAPKPreservationRecovery(authority, tc.active)
			if err != nil {
				t.Fatal(err)
			}
			var original apkInactiveRecoveryReview
			if err := decodeAPKTransitionJSON(raw, &original); err != nil {
				t.Fatal(err)
			}
			count := 17
			if tc.required {
				count++
			}
			if len(original.Evidence) != count || authority.plan.RecoveryPreCommitRequired != tc.required {
				t.Fatal("actual recovery writer did not retain the plan-conditioned evidence")
			}
			for _, kind := range []string{"valid", "missing-entry", "unknown-entry", "same-count-substitution", "wrong-original-digest", "changed-original-bytes", "missing-original-file", "opposite-plan"} {
				if !tc.required && kind != "valid" && kind != "unknown-entry" && kind != "opposite-plan" {
					continue
				}
				t.Run(kind, func(t *testing.T) {
					var review apkInactiveRecoveryReview
					if err := decodeAPKTransitionJSON(raw, &review); err != nil {
						t.Fatal(err)
					}
					plan := authority.plan
					switch kind {
					case "missing-entry":
						delete(review.Evidence, "original-runtime.json")
					case "unknown-entry":
						review.Evidence["foreign.json"] = strings.Repeat("e", 64)
					case "same-count-substitution":
						delete(review.Evidence, "original-runtime.json")
						review.Evidence["foreign.json"] = strings.Repeat("e", 64)
					case "wrong-original-digest":
						review.Evidence["original-runtime.json"] = strings.Repeat("e", 64)
					case "opposite-plan":
						plan.RecoveryPreCommitRequired = !tc.required
					}
					encoded, err := apkExecutionJSON(review)
					if err != nil {
						t.Fatal(err)
					}
					reads := map[string]int{}
					read := func(name string, limit int64) ([]byte, error) {
						if name == "original-runtime.json" && (!plan.RecoveryPreCommitRequired || limit != 1<<20) {
							t.Fatal("unrequested or unbounded original evidence read")
						}
						reads[name]++
						if name == "original-runtime.json" {
							if kind == "missing-original-file" {
								return nil, os.ErrNotExist
							}
							if kind == "changed-original-bytes" {
								return []byte("changed retained original\n"), nil
							}
						}
						return bytes.Clone(authority.records[name]), nil
					}
					err = validateAPKInactiveRecoveryApproval(encoded, authority.digest, plan, read)
					if kind == "valid" {
						if err != nil || len(reads) != count {
							t.Fatal("current writer output failed the recovery approval consumer", err, len(reads))
						}
						for name, calls := range reads {
							if calls != 1 {
								t.Fatal("recovery evidence was not read exactly once", name, calls)
							}
						}
					} else if err == nil {
						t.Fatal("unbound or wrong-plan recovery evidence was accepted")
					}
				})
			}
		})
	}
}

func TestAPKCurrentRecoveryApprovalReopensValidatedConsumers(t *testing.T) {
	for _, active := range []bool{false, true} {
		name := "inactive"
		if active {
			name = "active"
		}
		t.Run(name, func(t *testing.T) {
			fixture, _ := apkRecoveryOriginalRuntimeFixture(t, active, true)
			open := func(ctx context.Context, prepared *verifiedPreparedAPKTransition, digest string) (*apkInactiveCustody, error) {
				var services apkInactiveCustodyServices
				if active {
					var observation *nativeActivationPolicyObservation
					services, _, observation = apkActiveTestCustodyServices(t, prepared)
					observation.activeProtection.Core.Executable.Identity.Links = 0
					observation.activeProtection.Core.Executable.Identity.ChangedSec++
				} else {
					services, _, _ = apkInactiveTestCustodyServices(t, prepared)
				}
				return openAPKPreservationRecoveryCustody(ctx, prepared, digest, services, func(ctx context.Context, _ nativeActivationBindingPlan, _ NativeActivationCandidate, _ apkNativeHandoffRecord) (func(context.Context, bool) error, error) {
					return func(ctx context.Context, replaced bool) error {
						if !replaced {
							return errors.New("component recovery adopted original coordinator authority")
						}
						return ctx.Err()
					}, ctx.Err()
				}, active)
			}
			digest := fixture.review.PlanSHA256
			review, err := recoverAPKPreservationTransition(t.Context(), digest, "", fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, open, active)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := recoverAPKPreservationTransition(t.Context(), digest, apkTransitionDigest(review), fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, open, active); err != nil {
				t.Fatal("current recovery writer failed", err)
			}
			if fixture.calls != 1 {
				t.Fatal("recovery replayed the native runner")
			}
			if err := preflightAPKConfigurationActivationAt(t.Context(), fixture.services.hostRoot); err != nil {
				t.Fatal("completed current recovery left configuration activation debt", err)
			}
			handle, err := inspectAPKLauncherLifecycleRemovalAt(t.Context(), fixture.services.hostRoot)
			if err != nil {
				t.Fatal("completed current recovery failed the removal lineage reader", err)
			}
			if err := handle.close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
