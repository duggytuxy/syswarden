//go:build linux

package system

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"syswarden-cli/pkg/cronstate"
	"testing"
)

func apkCronObservationFixture(t *testing.T) (*apkInactiveCustody, string, func(context.Context) error) {
	t.Helper()
	provider := activationCronTestProvider("alpine")
	root, _ := activationCronTestRoot(t, provider)
	acquire := func() (nativeCronWriterLease, error) {
		return cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
	}
	held, err := acquire()
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "publication-")
	if err != nil {
		t.Fatal(err)
	}
	owner := &apkInactiveCustody{original: nativeActivationBindingPlan{RuntimePolicy: activePolicyFixture()}, lease: &apkCronWriterPolicyLease{apkInactiveLease: &apkInactiveTestLease{file: file}, cron: &nativeCronWriterCustody{source: held, acquire: acquire}}}
	t.Cleanup(func() {
		if err := owner.Close(); err != nil {
			t.Error(err)
		}
	})
	probe := func(ctx context.Context) error {
		_, _, err := preflightActivationCronAt(ctx, provider, false, func() error { return ctx.Err() }, root, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
		return err
	}
	return owner, root, probe
}

func TestAPKActiveCronObservationOwnLeaseCallbacksAndClosure(t *testing.T) {
	owner, root, probe := apkCronObservationFixture(t)
	if err := probe(t.Context()); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal("plain observer did not reproduce self-contention", err)
	}
	observed := owner.withCronObservation(func(ctx context.Context) (nativeActivationPolicyObservation, error) {
		return nativeActivationPolicyObservation{revalidate: probe, verifyPolicy: probe}, probe(ctx)
	})
	value, err := observed(t.Context())
	if err != nil {
		t.Fatal("owner-local observation refused", err)
	}
	for _, check := range []func(context.Context) error{value.revalidate, value.verifyPolicy} {
		if err := check(t.Context()); err != nil {
			t.Fatal("plain callback context lost held ownership", err)
		}
	}
	if another, err := cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid()); another != nil || !errors.Is(err, syscall.EWOULDBLOCK) {
		if another != nil {
			if cleanupErr := another.Close(); cleanupErr != nil {
				t.Error("private fixture cleanup:", cleanupErr)
			}
		}
		t.Fatal("observation released live writer", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := observed(t.Context()); err == nil {
		t.Fatal("closed owner observer accepted")
	}
	if value.revalidate(t.Context()) == nil || value.verifyPolicy(t.Context()) == nil {
		t.Fatal("returned callback survived owner closure")
	}
}

func TestAPKActiveCronObservationRefusesForeignOrSubstitutedCustody(t *testing.T) {
	for _, kind := range []string{"foreign-context", "closed-lease", "replaced-inode", "replaced-owner", "callback-closes", "callback-replaces"} {
		t.Run(kind, func(t *testing.T) {
			owner, root, probe := apkCronObservationFixture(t)
			ctx := t.Context()
			replace := func() error {
				path := filepath.Join(root, nativeCronWriterPath)
				if err := os.Rename(path, path+".old"); err != nil {
					return err
				}
				return os.WriteFile(path, []byte(nativeCronWriterContent), 0600)
			}
			observe := owner.withCronObservation(func(ctx context.Context) (nativeActivationPolicyObservation, error) {
				if err := probe(ctx); err != nil {
					return nativeActivationPolicyObservation{}, err
				}
				if kind == "callback-closes" {
					return nativeActivationPolicyObservation{}, owner.Close()
				}
				if kind == "callback-replaces" {
					return nativeActivationPolicyObservation{}, replace()
				}
				return nativeActivationPolicyObservation{}, nil
			})
			switch kind {
			case "foreign-context":
				other, _, _ := apkCronObservationFixture(t)
				ctx = context.WithValue(ctx, apkCronObservationKey{}, other.lease.(*apkCronWriterPolicyLease))
			case "closed-lease":
				if err := owner.lease.(*apkCronWriterPolicyLease).cron.Close(); err != nil {
					t.Fatal(err)
				}
			case "replaced-inode":
				if err := replace(); err != nil {
					t.Fatal(err)
				}
			case "replaced-owner":
				original := owner.lease
				other, _, _ := apkCronObservationFixture(t)
				owner.lease = other.lease
				t.Cleanup(func() { owner.lease = original })
			}
			if _, err := observe(ctx); err == nil {
				t.Fatal("invalid owner-local scheduling observation accepted")
			}
		})
	}
}

func apkCronObservedCoordinatorServices(t *testing.T, fixture *apkExecutionTestFixture, root string) (apkInactiveCustodyServices, **apkInactiveTestLease, *nativeActivationPolicyObservation) {
	t.Helper()
	services, inner, evidence := apkActiveCoordinatorFixtureServices(t, fixture)
	return apkCronObservedTestServices(t, services, root), inner, evidence
}

func apkCronObservedTestServices(t *testing.T, services apkInactiveCustodyServices, root string) apkInactiveCustodyServices {
	t.Helper()
	originalHold, originalObserve := services.hold, services.observe
	provider := activationCronTestProvider("alpine")
	acquire := func() (nativeCronWriterLease, error) {
		return cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
	}
	services.hold = func(ctx context.Context, binding apkTransitionPolicyBinding) (apkInactiveLease, error) {
		publication, err := originalHold(ctx, binding)
		if err != nil {
			return nil, err
		}
		writer, err := acquire()
		if err != nil {
			return nil, errors.Join(err, publication.Close())
		}
		return &apkCronWriterPolicyLease{apkInactiveLease: publication, cron: &nativeCronWriterCustody{source: writer, acquire: acquire}}, nil
	}
	probe := func(ctx context.Context) error {
		_, _, err := preflightActivationCronAt(ctx, provider, false, func() error { return ctx.Err() }, root, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
		return err
	}
	services.observe = func(ctx context.Context) (nativeActivationPolicyObservation, error) {
		if err := probe(ctx); err != nil {
			return nativeActivationPolicyObservation{}, err
		}
		value, err := originalObserve(ctx)
		if err != nil {
			return value, err
		}
		oldRevalidate, oldPolicy := value.revalidate, value.verifyPolicy
		value.revalidate = func(check context.Context) error { return errors.Join(probe(check), oldRevalidate(check)) }
		value.verifyPolicy = func(check context.Context) error { return errors.Join(probe(check), oldPolicy(check)) }
		return value, nil
	}
	return services
}

// The complete review, execution and terminal composition uses real writer FDs
// and read-only scheduling checks. Native process/host observations remain the
// existing signed inert fixture, not a native execution acceptance claim.
func TestAPKActiveCronObservationReviewAndTerminalKeepOwnLease(t *testing.T) {
	fixture, _, runner, bind := apkTerminalReadyFixture(t, func(_ *authenticatedAPKCandidate, services *apkTransitionServices) { apkActiveTestSource(t, services) })
	root, _ := activationCronTestRoot(t, activationCronTestProvider("alpine"))
	retained := bindAPKRetainedCronTestActivation(t, fixture, root)
	planning, planned, _ := apkCronObservedCoordinatorServices(t, fixture, root)
	review, err := reviewAPKPreservationTransitionExecution(t.Context(), fixture.preparation.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, planning, true)
	if err != nil || review == nil || (*planned).closes != 1 || fixture.calls != 0 {
		t.Fatal("read-only review lost writer custody or dispatched", err)
	}
	custody, held, evidence := apkCronObservedCoordinatorServices(t, fixture, root)
	run := func(ctx context.Context, preparation, execution string, keys map[string]ed25519.PublicKey, attest installedVersionAttestor, services apkTransitionServices, factory apkExecutionBoundaryFactory) error {
		native := func(check context.Context, prepared *verifiedPreparedAPKTransition, overlay *os.File, arguments []string, out io.Writer) error {
			if err := runner(check, prepared, overlay, arguments, out); err != nil {
				return err
			}
			evidence.activeProtection.Core.Executable.Identity.Links = 0
			evidence.activeProtection.Core.Executable.Identity.ChangedSec++
			return nil
		}
		if err := executeAPKTransitionWith(ctx, preparation, execution, keys, attest, services, factory, apkExecutionServices{run: native}); err != nil {
			return err
		}
		bind()
		return nil
	}
	err = executeAPKPreservationTransitionWith(t.Context(), fixture.preparation.PlanSHA256, review.PlanSHA256, fixture.candidate.keys, fixture.candidate.attestInstalled, fixture.services, custody, run, true)
	if err != nil || (*held).closes != 1 || fixture.calls != 1 {
		t.Fatal("active terminal lost or leaked writer custody", err)
	}
	assertAPKExecutionState(t, fixture, "terminal-closed", true)
	if retained.revalidate == 0 || retained.installed == 0 {
		t.Fatal("composed path did not exercise retained cron revalidation and exact candidate verification", *retained)
	}
	next, err := cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
	if err != nil {
		t.Fatal("terminal did not close writer", err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAPKActiveCronObservationFollowsOnlyHeldCandidateReplacement(t *testing.T) {
	owner, root, probe := apkCronObservationFixture(t)
	candidateChecks := 0
	activation := owner.withCronActivation(apkRetainedCronTestActivation{apkTransitionActivation: apkTransitionTestActivation{}, revalidate: probe, installed: func(ctx context.Context) error { candidateChecks++; return ctx.Err() }})
	observe := owner.withCronObservation(func(ctx context.Context) (nativeActivationPolicyObservation, error) {
		return nativeActivationPolicyObservation{revalidate: probe, verifyPolicy: probe}, probe(ctx)
	})
	if _, err := observe(t.Context()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, nativeCronWriterPath)
	oldPath := path + ".source"
	if err := os.Rename(path, oldPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(nativeCronWriterContent), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := observe(t.Context()); err == nil {
		t.Fatal("unheld replacement was observed")
	}
	if activation.Revalidate(t.Context()) == nil {
		t.Fatal("retained activation accepted an unheld replacement")
	}
	if err := activation.VerifyInstalledCandidate(t.Context()); err != nil {
		t.Fatal("delegated candidate verification acquired premature writer custody", err)
	}
	custody := owner.lease.(*apkCronWriterPolicyLease).cron
	if candidateChecks != 1 || custody.candidate != nil {
		t.Fatal("candidate verification was skipped or changed writer handoff ordering")
	}
	if err := custody.Revalidate(false); err == nil {
		t.Fatal("replacement admitted before native boundary")
	}
	if err := custody.Revalidate(true); err != nil {
		t.Fatal("candidate writer custody unavailable after native boundary", err)
	}
	if err := errors.Join(activation.Revalidate(t.Context()), activation.VerifyInstalledCandidate(t.Context())); err != nil {
		t.Fatal("retained activation did not use the held candidate inode", err)
	}
	value, err := observe(t.Context())
	if err != nil || value.revalidate(t.Context()) != nil {
		t.Fatal("held candidate observation refused", err)
	}
	old, err := os.Open(oldPath) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := syscall.Flock(int(old.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal("source writer inode was released before terminal closure", err)
	}
	if another, err := cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid()); another != nil || !errors.Is(err, syscall.EWOULDBLOCK) {
		if another != nil {
			if cleanupErr := another.Close(); cleanupErr != nil {
				t.Error("private fixture cleanup:", cleanupErr)
			}
		}
		t.Fatal("candidate writer inode is not serialized", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := observe(t.Context()); err == nil || value.revalidate(t.Context()) == nil || activation.Revalidate(t.Context()) == nil {
		t.Fatal("closed replacement custody remained observable")
	}
	if err := syscall.Flock(int(old.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(old.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	next, err := cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
	if err != nil {
		t.Fatal("candidate writer was not released after owner closure", err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}
