//go:build linux

package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"syswarden-cli/pkg/integration"

	"github.com/spf13/cobra"
)

func TestLegacyCompletionEffectOnlyInInstallActivation(t *testing.T) {
	first := integration.LegacyBashCompletionReview{Disposition: "remove", GenerationSHA256: strings.Repeat("a", 64)}
	inspect := func() (integration.LegacyBashCompletionReview, error) { return first, nil }
	install := configurationActivationPlan{Operation: "install"}
	if _, err := addInstallCompletionEffect(&install, inspect); err != nil || install.LegacyCompletion == nil ||
		*install.LegacyCompletion != first || len(install.Effects) != 1 || !strings.Contains(install.Effects[0].Detail, "/etc/bash_completion.d/syswarden") {
		t.Fatal("missing explicit installation effect", err)
	}
	digest, err := activationPlanDigest(install)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []integration.LegacyBashCompletionReview{{Disposition: "remove", GenerationSHA256: strings.Repeat("b", 64)}, {Disposition: "absent"}, {Disposition: "preserve"}} {
		plan := configurationActivationPlan{Operation: "install"}
		if _, err := addInstallCompletionEffect(&plan, func() (integration.LegacyBashCompletionReview, error) { return other, nil }); err != nil {
			t.Fatal(err)
		}
		if different, err := activationPlanDigest(plan); err != nil || different == digest {
			t.Fatal("approval did not change with the reviewed generation", err)
		}
	}
	reload := configurationActivationPlan{Operation: "reload"}
	before, err := activationPlanDigest(reload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := addInstallCompletionEffect(&reload, func() (integration.LegacyBashCompletionReview, error) {
		t.Fatal("reload inspected installation completion")
		return first, nil
	}); err != nil {
		t.Fatal(err)
	}
	if after, err := activationPlanDigest(reload); err != nil || after != before {
		t.Fatal("reload review changed", err)
	}
}

func TestLegacyCompletionInstallUsesItsReviewedEffect(t *testing.T) {
	oldApply := applyActivationLegacyCompletion
	t.Cleanup(func() {
		applyActivationLegacyCompletion = oldApply
	})
	want := integration.LegacyBashCompletionReview{Disposition: "remove", GenerationSHA256: strings.Repeat("a", 64)}
	calls := 0
	applyActivationLegacyCompletion = func(got integration.LegacyBashCompletionReview, raw []byte, digest string, guard func() error) error {
		if string(raw) != "reviewed" || digest != "approved plan" || guard == nil || guard() != nil {
			t.Fatal("original approval or plan lost")
		}
		if got != want {
			t.Fatal("wrong approved generation")
		}
		calls++
		return nil
	}
	command := &cobra.Command{Use: "install"}
	if err := reconcileLegacyCompletionAfterInstall(command); err == nil || calls != 0 {
		t.Fatal(err)
	}
	command.Flags().String("approve-plan", "", "")
	if err := command.Flags().Set("approve-plan", "test"); err != nil {
		t.Fatal(err)
	}
	if err := reconcileLegacyCompletionAfterInstall(command); err == nil || calls != 0 {
		t.Fatal("lost approved context reached unreviewed removal", err)
	}
	e := &activationExecution{command: command, operation: "install", phase: activationApplying, completion: &want, completionPlan: []byte("reviewed"), completionPlanSHA: "approved plan",
		verifyAuthority: func(context.Context) error { return nil }}
	command.SetContext(context.WithValue(context.Background(), activationExecutionKey{}, e))
	if err := reconcileLegacyCompletionAfterInstall(command); err != nil || calls != 1 {
		t.Fatal(calls, err)
	}
	e.completion = nil
	if err := reconcileLegacyCompletionAfterInstall(command); err == nil || calls != 1 {
		t.Fatal("missing approved effect authorized removal")
	}
}

func TestLegacyCompletionPlansPreserveHistoricalNoEffectApprovals(t *testing.T) {
	// Golden hashes use the field order and encoding of commit 74657159.
	const oldInstall = "5e552af3f5d0f2114c553a73027d77bd8a0444c8d3985e0b9576744aad1e14ee"
	const oldReload = "2de89993dfcff0b8fc270d56a43b38a20f9eca75dafaa84abbd922e8396e1b42"
	for _, state := range []string{"absent", "preserve", "remove"} {
		plan := configurationActivationPlan{Schema: "syswarden-command-activation-plan-v2", Operation: "install"}
		selected := integration.LegacyBashCompletionReview{Disposition: state}
		observed, err := addInstallCompletionEffect(&plan, func() (integration.LegacyBashCompletionReview, error) { return selected, nil })
		if err != nil || observed == nil || *observed != selected {
			t.Fatal("lost the runtime observation", err)
		}
		_, digest, err := encodeActivationPlan(plan)
		if err != nil || (digest == oldInstall) != (state != "remove") || (plan.LegacyCompletion != nil) != (state == "remove") {
			t.Fatal("historical authority unexpectedly changed or widened", state, digest, err)
		}
	}
	_, digest, err := encodeActivationPlan(configurationActivationPlan{Schema: "syswarden-command-activation-plan-v2", Operation: "reload"})
	if err != nil || digest != oldReload {
		t.Fatal("historical reload digest changed", digest, err)
	}
}

func TestExplicitDebianRetentionAppearsInInstallPlan(t *testing.T) {
	review := integration.LegacyBashCompletionReview{Disposition: "retain-operator", GenerationSHA256: strings.Repeat("a", 64), DirectorySHA256: strings.Repeat("b", 64), OwnershipSHA256: strings.Repeat("c", 64)}
	plan := configurationActivationPlan{Operation: "install"}
	if _, err := addInstallCompletionEffect(&plan, func() (integration.LegacyBashCompletionReview, error) { return review, nil }); err != nil {
		t.Fatal(err)
	}
	if plan.LegacyCompletion == nil || *plan.LegacyCompletion != review || len(plan.Effects) != 1 || !strings.Contains(plan.Effects[0].Detail, review.OwnershipSHA256) {
		t.Fatal("independent declaration missing from operator review")
	}
}

func TestNativeRemovalRequiresFinalObservationForApprovedCompletion(t *testing.T) {
	early, ordinary, declared := checkAppliedCompletionForRemoval, attestHistoricalHostRemovalComplete, attestDeclaredNativeCompletion
	t.Cleanup(func() {
		checkAppliedCompletionForRemoval, attestHistoricalHostRemovalComplete, attestDeclaredNativeCompletion = early, ordinary, declared
	})
	checkAppliedCompletionForRemoval = func() (bool, error) { return true, nil }
	attestHistoricalHostRemovalComplete = func() error { t.Fatal("positive commitment used a simple absence inventory"); return nil }
	missing := errors.New("approved completion absent during final check")
	attestDeclaredNativeCompletion = func(context.Context, func() error) error { return missing }
	if err := attestNativeHistoricalRemoval(t.Context()); !errors.Is(err, missing) {
		t.Fatal("lost terminal observation", err)
	}
}
