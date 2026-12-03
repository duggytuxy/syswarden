//go:build linux

package system

import (
	"context"
	"testing"
)

func TestNativeExecutableRetainedLeaseSelectionPrecedesEveryModeEffect(t *testing.T) {
	var attempts [3]*nativeExecutableFenceAttempt
	for index, name := range []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath} {
		host, _, original := nativeFixedFenceFixture(t, name)
		a, err := prepareNativeExecutableFence(t.Context(), host, name, original)
		if a != nil {
			t.Cleanup(func() { _ = a.close() })
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := a.selectRetainedLease(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := a.selectRetainedLease(t.Context()); err == nil {
			t.Fatal("retained lease selection repeated")
		}
		attempts[index] = a
	}
	for _, a := range attempts {
		requireActualRetainedWriteLease(t, a)
		actual, err := historicalNativeFile(a.image.file)
		if err != nil || actual != a.image.original || a.commitAttempted || a.modeApplied {
			t.Fatal("three-image lease acquisition caused a mode effect", err)
		}
	}
	for _, a := range attempts {
		if err := a.commitRetainingLease(t.Context()); err != nil {
			t.Fatal(err)
		}
		requireActualRetainedWriteLease(t, a)
	}
}

func TestNativeExecutableRetainedCommitSelectionCannotRetryCanceledAttempt(t *testing.T) {
	host, _, original := historicalExecutableFixture(t)
	a, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
	if a != nil {
		defer a.close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := a.selectRetainedLease(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.commitRetainingLease(ctx); err == nil {
		t.Fatal("canceled selected commit was not refused")
	}
	if err := a.commitRetainingLease(t.Context()); err == nil {
		t.Fatal("one-shot selected commit was retried with a new context")
	}
	actual, err := historicalNativeFile(a.image.file)
	if err != nil || actual != original || a.modeApplied {
		t.Fatal("refused commit changed its original image", err)
	}
	requireActualRetainedWriteLease(t, a)
}
