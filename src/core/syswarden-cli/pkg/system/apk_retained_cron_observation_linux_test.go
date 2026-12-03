//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"syswarden-cli/pkg/cronstate"
)

// Retained revalidation performs real read-only cron admission. Candidate
// verification checks the exact installed fixture bytes without cron admission.
// Daemon identity remains the existing signed inert component fixture.
type apkRetainedCronTestActivation struct {
	apkTransitionActivation
	revalidate func(context.Context) error
	installed  func(context.Context) error
}

func (activation apkRetainedCronTestActivation) Revalidate(ctx context.Context) error {
	if err := activation.revalidate(ctx); err != nil {
		return err
	}
	return activation.apkTransitionActivation.Revalidate(ctx)
}

func (activation apkRetainedCronTestActivation) VerifyInstalledCandidate(ctx context.Context) error {
	if err := activation.installed(ctx); err != nil {
		return err
	}
	return activation.apkTransitionActivation.VerifyInstalledCandidate(ctx)
}

type apkRetainedCronTestCalls struct{ revalidate, installed int }

func bindAPKRetainedCronTestActivation(t *testing.T, fixture *apkExecutionTestFixture, root string) *apkRetainedCronTestCalls {
	t.Helper()
	calls := &apkRetainedCronTestCalls{}
	originalFactory := fixture.services.activation
	provider := activationCronTestProvider("alpine")
	probe := func(ctx context.Context) error {
		_, _, err := preflightActivationCronAt(ctx, provider, false, func() error { return ctx.Err() }, root, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
		return err
	}
	fixture.services.activation = func(ctx context.Context, candidate authenticatedAPKCandidate) (apkTransitionActivation, error) {
		original, err := originalFactory(ctx, candidate)
		if err != nil {
			return nil, err
		}
		capability, err := attestNativeActivationCandidate(ctx, candidate.target, candidate.file)
		if err != nil {
			return nil, err
		}
		raw, err := original.DurableEffects()
		if err != nil {
			return nil, err
		}
		var plan nativeActivationBindingPlan
		if err := decodeAPKTransitionJSON(raw, &plan); err != nil {
			return nil, err
		}
		if plan.ActiveProtection == nil {
			return nil, errors.New("retained cron fixture requires active protection")
		}
		observed, err := captureNativeActivePolicyWith(ctx,
			func(check context.Context) (apkTransitionPolicyBinding, error) {
				return plan.RuntimePolicy, check.Err()
			},
			func(check context.Context) (*nativeActiveProtection, error) {
				if err := probe(check); err != nil {
					return nil, err
				}
				copy := *plan.ActiveProtection
				return &copy, nil
			})
		if err != nil {
			return nil, err
		}
		return apkRetainedCronTestActivation{
			apkTransitionActivation: original,
			revalidate: func(check context.Context) error {
				if check.Value(apkCronObservationKey{}) != nil {
					calls.revalidate++
				}
				return observed.revalidate(check)
			},
			installed: func(check context.Context) error {
				calls.installed++
				return capability.verifyInstalledAt(check, fixture.services.hostRoot, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			},
		}, nil
	}
	return calls
}

func TestAPKActiveRetainedCronActivationPreservesCapabilitiesAndOwner(t *testing.T) {
	owner, _, probe := apkCronObservationFixture(t)
	original := &apkRetainedCronTestActivation{apkTransitionActivation: apkTransitionTestActivation{}, revalidate: probe, installed: func(ctx context.Context) error { return ctx.Err() }}
	adapted := owner.withCronActivation(original)
	before, err := original.DurableEffects()
	if err != nil {
		t.Fatal(err)
	}
	after, err := adapted.DurableEffects()
	if err != nil || !bytes.Equal(before, after) || adapted.OriginalRuntime() != original.OriginalRuntime() || adapted.EffectPlanSHA256() != original.EffectPlanSHA256() {
		t.Fatal("retained activation capabilities changed", err)
	}
	if err := errors.Join(adapted.Revalidate(t.Context()), adapted.VerifyInstalledCandidate(t.Context())); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if adapted.Revalidate(t.Context()) == nil {
		t.Fatal("retained revalidation survived owner closure")
	}
}

func TestAPKActiveRetainedCronActivationRejectsChangedCustody(t *testing.T) {
	for _, kind := range []string{"foreign-context", "closed-owner", "closed-writer", "substituted-owner", "replaced-inode", "callback-closes", "callback-replaces", "callback-error"} {
		t.Run(kind, func(t *testing.T) {
			owner, root, probe := apkCronObservationFixture(t)
			replace := func() error {
				path := filepath.Join(root, nativeCronWriterPath)
				if err := os.Rename(path, path+".old"); err != nil {
					return err
				}
				return os.WriteFile(path, []byte(nativeCronWriterContent), 0600)
			}
			sentinel := errors.New("retained callback refused")
			check := func(ctx context.Context) error {
				if err := probe(ctx); err != nil {
					return err
				}
				switch kind {
				case "callback-closes":
					return owner.Close()
				case "callback-replaces":
					return replace()
				case "callback-error":
					return sentinel
				}
				return nil
			}
			adapted := owner.withCronActivation(&apkRetainedCronTestActivation{apkTransitionActivation: apkTransitionTestActivation{}, revalidate: check, installed: check})
			ctx := t.Context()
			switch kind {
			case "foreign-context":
				other, _, _ := apkCronObservationFixture(t)
				ctx = context.WithValue(ctx, apkCronObservationKey{}, other.lease.(*apkCronWriterPolicyLease))
			case "closed-owner":
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
			case "closed-writer":
				if err := owner.lease.(*apkCronWriterPolicyLease).cron.Close(); err != nil {
					t.Fatal(err)
				}
			case "substituted-owner":
				held := owner.lease
				other, _, _ := apkCronObservationFixture(t)
				owner.lease = other.lease
				t.Cleanup(func() { owner.lease = held })
			case "replaced-inode":
				if err := replace(); err != nil {
					t.Fatal(err)
				}
			}
			err := adapted.Revalidate(ctx)
			if err == nil || kind == "callback-error" && !errors.Is(err, sentinel) {
				t.Fatal("retained activation accepted changed custody or lost original failure", err)
			}
		})
	}
}

func TestAPKActiveRecoveryCronObservationUsesOnlyItsLiveOwner(t *testing.T) {
	for _, outcome := range []string{"success", "late-writer-close"} {
		t.Run(outcome, func(t *testing.T) {
			fixture, _ := apkTerminalCompleteFixtureWithSetup(t, func(_ *authenticatedAPKCandidate, services *apkTransitionServices) { apkActiveTestSource(t, services) })
			root, _ := activationCronTestRoot(t, activationCronTestProvider("alpine"))
			var leases []*apkInactiveTestLease
			changed := false
			open := func(ctx context.Context, prepared *verifiedPreparedAPKTransition, digest string) (*apkInactiveCustody, error) {
				if prepared.activation != nil {
					t.Fatal("recovery recaptured an original activation binding")
				}
				services, held, observed := apkActiveTestCustodyServices(t, prepared)
				observed.activeProtection.Core.Executable.Identity.Links = 0
				observed.activeProtection.Core.Executable.Identity.ChangedSec++
				services = apkCronObservedTestServices(t, services, root)
				originalHold, originalObserve := services.hold, services.observe
				var writer *apkCronWriterPolicyLease
				services.hold = func(check context.Context, binding apkTransitionPolicyBinding) (apkInactiveLease, error) {
					lease, err := originalHold(check, binding)
					if err == nil {
						writer = lease.(*apkCronWriterPolicyLease)
					}
					return lease, err
				}
				services.observe = func(check context.Context) (nativeActivationPolicyObservation, error) {
					value, err := originalObserve(check)
					if err == nil && changed && outcome == "late-writer-close" {
						err = writer.cron.Close()
					}
					return value, err
				}
				process := func(check context.Context, original nativeActivationBindingPlan, candidate NativeActivationCandidate, handoff apkNativeHandoffRecord) (func(context.Context, bool) error, error) {
					if !original.validPublicationBinding(candidate) || handoff.PlanSHA256 != digest {
						return nil, errors.New("recovery source fixture is incomplete")
					}
					return func(check context.Context, replaced bool) error {
						if !replaced {
							return errors.New("recovery cannot act before replacement")
						}
						return check.Err()
					}, check.Err()
				}
				owner, err := openAPKPreservationRecoveryCustody(ctx, prepared, digest, services, process, true)
				if *held != nil {
					leases = append(leases, *held)
				}
				return owner, err
			}
			review, err := recoverAPKPreservationTransition(t.Context(), fixture.review.PlanSHA256, "", fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, open, true)
			if err != nil {
				t.Fatal("cron-backed recovery review failed", err)
			}
			changed = true
			_, err = recoverAPKPreservationTransition(t.Context(), fixture.review.PlanSHA256, apkTransitionDigest(review), fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, open, true)
			if (err == nil) != (outcome == "success") {
				t.Fatal("cron-backed recovery lost live custody", err)
			}
			assertAPKExecutionState(t, fixture, "terminal-closed", outcome == "success")
			if fixture.calls != 1 {
				t.Fatal("recovery replayed native execution")
			}
			for _, lease := range leases {
				if lease.closes != 1 {
					t.Fatal("recovery did not close its publication owner exactly once")
				}
			}
			next, err := cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
			if err != nil {
				t.Fatal("recovery leaked scheduling serialization", err)
			}
			if err := next.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
