//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func activePolicyFixture() apkTransitionPolicyBinding {
	return apkTransitionPolicyBinding{ApprovalSHA256: strings.Repeat("d", 64), PolicySHA256: strings.Repeat("e", 64), HostSHA256: strings.Repeat("f", 64), LifecycleMode: apkActivePreservationMode, AppliedWitnessSHA256: strings.Repeat("c", 64)}
}

func apkActiveTestSource(t *testing.T, services *apkTransitionServices) {
	t.Helper()
	apkInactiveTestSource(t, services)
	services.policy = func(ctx context.Context) (apkTransitionPolicyBinding, error) { return activePolicyFixture(), ctx.Err() }
}

func apkActiveTestCustodyServices(t *testing.T, prepared *verifiedPreparedAPKTransition) (apkInactiveCustodyServices, **apkInactiveTestLease, *nativeActivationPolicyObservation) {
	t.Helper()
	raw, err := apkTerminalEffectReader(prepared)()
	if err != nil {
		t.Fatal(err)
	}
	original, err := verifyAPKTerminalEffectPlan(raw, prepared)
	if err != nil {
		t.Fatal(err)
	}
	protection := *original.ActiveProtection
	var lease *apkInactiveTestLease
	observed := &nativeActivationPolicyObservation{binding: activePolicyFixture(), hostSHA256: protection.HostSHA256, activeProtection: &protection, revalidate: func(ctx context.Context) error { return ctx.Err() }, verifyPolicy: func(ctx context.Context) error { return ctx.Err() }}
	services := apkInactiveCustodyServices{
		hold: func(ctx context.Context, expected apkTransitionPolicyBinding) (apkInactiveLease, error) {
			if expected != observed.binding || lease != nil {
				return nil, errors.New("incorrect or repeated active publication acquisition")
			}
			file := apkExecutionFactoryTestRoot(t, filepath.Join(prepared.services.hostRoot, "etc/syswarden/config"))
			if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				return nil, err
			}
			lease = &apkInactiveTestLease{file: file, digest: expected.AppliedWitnessSHA256}
			return lease, ctx.Err()
		},
		observe: func(ctx context.Context) (nativeActivationPolicyObservation, error) {
			if lease == nil || lease.closes != 0 {
				return nativeActivationPolicyObservation{}, errors.New("active observer lost original custody")
			}
			return *observed, ctx.Err()
		},
		source: func(ctx context.Context, original nativeActivationBindingPlan, candidate NativeActivationCandidate) (func(context.Context, bool) error, error) {
			if !original.validPublicationBinding(candidate) {
				return nil, errors.New("incomplete original source capability")
			}
			return func(check context.Context, _ bool) error { return check.Err() }, ctx.Err()
		},
		installed: func(ctx context.Context, candidate NativeActivationCandidate) error {
			return candidate.verifyInstalledAt(ctx, prepared.services.hostRoot, apkInactiveTestID(t, os.Geteuid()), apkInactiveTestID(t, os.Getegid()))
		},
	}
	return services, &lease, observed
}

func apkActiveCoordinatorFixtureServices(t *testing.T, fixture *apkExecutionTestFixture) (apkInactiveCustodyServices, **apkInactiveTestLease, *nativeActivationPolicyObservation) {
	t.Helper()
	prepared, err := openVerifiedPreparedAPKTransition(t.Context(), fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services)
	if err != nil {
		t.Fatal(err)
	}
	services, held, observed := apkActiveTestCustodyServices(t, prepared)
	if err := prepared.Close(); err != nil {
		t.Fatal(err)
	}
	return services, held, observed
}

// Signed inert payloads, real publication locks, real launcher ownership and
// the actual execution/terminal composition are used here. Native processes and
// acknowledgments are explicit fixtures, not native qualification evidence.
func TestAPKActiveCoordinatorPreservesOriginalRuntimeAndKeepsActivationPending(t *testing.T) {
	for _, selected := range nativeProductPackageNames {
		for _, outcome := range []string{"success", "core-restart", "core-bytes", "host-drift", "approval-drift", "native-failure", "missing-completion", "close-failure", "wrong-execution"} {
			t.Run(selected+"/"+outcome, func(t *testing.T) {
				fixture, _, runner, bind := apkTerminalReadyFixture(t, func(candidate *authenticatedAPKCandidate, services *apkTransitionServices) {
					if selected == baseNativePackageName {
						*candidate, *services, _ = apkTransitionFixtureForName(t, selected)
						services.root = filepath.Join(services.hostRoot, strings.TrimPrefix(apkTransitionRoot, "/"))
					}
					apkActiveTestSource(t, services)
				})
				planning, plannedLease, _ := apkActiveCoordinatorFixtureServices(t, fixture)
				review, err := planAPKPreservationTransitionExecution(t.Context(), fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, planning, true)
				if err != nil || review == nil || !review.RuntimeActivationPending || review.PlanSHA256 != fixture.review.PlanSHA256 || (*plannedLease).closes != 1 || fixture.calls != 0 {
					t.Fatal("active planning lost original custody or disposition", err)
				}
				custody, lease, observed := apkActiveCoordinatorFixtureServices(t, fixture)
				digest := review.PlanSHA256
				if outcome == "wrong-execution" {
					digest = strings.Repeat("f", 64)
				}
				run := func(ctx context.Context, preparation, execution string, keys map[string]ed25519.PublicKey, attest installedVersionAttestor, services apkTransitionServices, factory apkExecutionBoundaryFactory) error {
					guarded := func(ctx context.Context, prepared *verifiedPreparedAPKTransition) (apkExecutionBoundary, error) {
						boundary, err := factory(ctx, prepared)
						if err == nil && outcome == "close-failure" {
							(*lease).closeErr = errors.New("fixture publication close failure")
						}
						return boundary, err
					}
					native := func(ctx context.Context, prepared *verifiedPreparedAPKTransition, overlay *os.File, arguments []string, out io.Writer) error {
						if outcome == "native-failure" {
							fixture.calls++
							return errors.New("fixture native failure")
						}
						if err := runner(ctx, prepared, overlay, arguments, out); err != nil {
							return err
						}
						observed.activeProtection.Core.Executable.Identity.Links = 0
						observed.activeProtection.Core.Executable.Identity.ChangedSec++
						return nil
					}
					if err := executeAPKTransitionWith(ctx, preparation, execution, keys, attest, services, guarded, apkExecutionServices{run: native}); err != nil {
						return err
					}
					bind()
					switch outcome {
					case "core-restart":
						observed.activeProtection.Core.Start++
					case "core-bytes":
						observed.activeProtection.Core.Executable.SHA256 = strings.Repeat("f", 64)
					case "host-drift":
						observed.hostSHA256 = strings.Repeat("f", 64)
					case "approval-drift":
						observed.binding.AppliedWitnessSHA256 = strings.Repeat("f", 64)
					case "missing-completion":
						return os.Remove(filepath.Join(fixture.review.Directory, "completed.json"))
					}
					return nil
				}
				err = executeAPKPreservationTransitionWith(t.Context(), fixture.preparation.PlanSHA256, digest, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, custody, run, true)
				if (err == nil) != (outcome == "success") {
					t.Fatal("active transaction accepted incomplete preservation", err)
				}
				if *lease == nil || (*lease).closes != 1 {
					t.Fatal("active custody did not close exactly once")
				}
				expectedCalls := 1
				if outcome == "wrong-execution" {
					expectedCalls = 0
				}
				if fixture.calls != expectedCalls {
					t.Fatal("native execution replayed or bypassed approval")
				}
				assertAPKExecutionState(t, fixture, "terminal-closed", outcome == "success")
				if outcome == "success" {
					if !fixture.review.RuntimeActivationPending {
						t.Fatal("payload completion claimed runtime activation")
					}
					if err := preflightAPKConfigurationActivationAt(t.Context(), fixture.services.hostRoot); err != nil {
						t.Fatal("complete payload result did not permit separate activation review", err)
					}
				}
			})
		}
	}
}

func TestAPKActivePolicyNeverFallsBackOrRecapturesOriginalProtection(t *testing.T) {
	policy := activePolicyFixture()
	protection := activeProtectionFixture()
	capture := func(ctx context.Context) (apkTransitionPolicyBinding, error) { return policy, ctx.Err() }
	observe := func(ctx context.Context) (*nativeActiveProtection, error) { return protection, ctx.Err() }
	authority, err := captureNativeActivePolicyWith(t.Context(), capture, observe)
	if err != nil {
		t.Fatal(err)
	}
	protection.Core.Start++
	if err := authority.revalidate(t.Context()); err == nil {
		t.Fatal("source process recaptured as original authority")
	}
	if err := authority.verifyPolicy(t.Context()); err != nil {
		t.Fatal("policy-only verification adopted a process claim", err)
	}
	policy.AppliedWitnessSHA256 = strings.Repeat("b", 64)
	if err := authority.verifyPolicy(t.Context()); err == nil {
		t.Fatal("original applied identities recaptured")
	}
	for _, other := range []apkTransitionPolicyBinding{inactivePolicyFixture(), {}, {ApprovalSHA256: strings.Repeat("a", 64), PolicySHA256: strings.Repeat("b", 64), HostSHA256: strings.Repeat("c", 64)}} {
		policy = other
		if _, err := captureNativeActivePolicyWith(t.Context(), capture, observe); err == nil {
			t.Fatal("active capture adopted another lifecycle mode")
		}
	}
}
