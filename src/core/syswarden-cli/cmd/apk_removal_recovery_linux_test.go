//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

func TestAPKRemovalPublicRouteAndDebt(t *testing.T) {
	old := verifyAPKRemovalDebtHook
	defer func() { verifyAPKRemovalDebtHook = old }()
	debt := errors.New("retained removal evidence")
	verifyAPKRemovalDebtHook = func(context.Context) error { return debt }
	exact, _, err := rootCmd.Find([]string{"recover-removal", "apk"})
	if err != nil || exact == nil || exact != registeredAPKRemovalInspectionCmd {
		t.Fatal("public route is not registered", err)
	}
	if err := rootCmd.PersistentPreRunE(exact, nil); err != nil {
		t.Fatal("inspection entered mutating preparation", err)
	}
	if err := enforceNativeUpdateDebt(exact); err != nil {
		t.Fatal("read-only journal inspection blocked", err)
	}
	for _, path := range []string{"uninstall", "prepare-package-removal", "install", "reload", "config activate", "update active recover", "update inactive recover", "update native recover", "repair recover"} {
		cmd, _, err := rootCmd.Find(strings.Fields(path))
		if err != nil {
			t.Fatal(err)
		}
		if err = enforceNativeUpdateDebt(cmd); !errors.Is(err, debt) {
			t.Fatal("operation escaped removal debt", path, err)
		}
	}
	parent := &cobra.Command{Use: "recover-removal"}
	fake := &cobra.Command{Use: "apk"}
	parent.AddCommand(fake)
	if err := enforceNativeUpdateDebt(fake); !errors.Is(err, debt) {
		t.Fatal("name spoof bypassed debt", err)
	}
	unregistered := newAPKRemovalInspectionCommand(nil)
	if err := enforceNativeUpdateDebt(unregistered); !errors.Is(err, debt) {
		t.Fatal("unregistered factory bypassed debt", err)
	}
}

func TestAPKRemovalPublicInspectionHasNoApply(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, kind := range []string{"inspect", "missing", "traversal", "apply", "extra-arg", "unexpected-authority", "missing-debt", "wrong-original"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			cmd := newAPKRemovalInspectionCommand(func(ctx context.Context, got string) (*system.APKRemovalRecoveryReview, error) {
				calls++
				if got != digest || ctx == nil {
					t.Fatal("unbound inspection")
				}
				r := &system.APKRemovalRecoveryReview{Schema: "syswarden-apk-removal-recovery-review/v1", OriginalSHA256: digest, PackageName: "syswarden-base", RecoveryRequired: true}
				if kind == "unexpected-authority" {
					r.MutationAuthorized = true
				}
				if kind == "missing-debt" {
					r.RecoveryRequired = false
				}
				if kind == "wrong-original" {
					r.OriginalSHA256 = strings.Repeat("b", 64)
				}
				return r, nil
			})
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			args := []string{"--original-sha256", digest}
			switch kind {
			case "missing":
				args = nil
			case "traversal":
				args[1] = "../" + digest
			case "apply":
				args = append(args, "--apply")
			case "extra-arg":
				args = append(args, "remove")
			}
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(t.Context())
			if (err == nil) != (kind == "inspect") {
				t.Fatal("invalid public outcome", kind, err)
			}
			if kind == "inspect" && (calls != 1 || !strings.Contains(out.String(), "Recovery remains required") || !strings.Contains(out.String(), `"mutation_authorized": false`)) {
				t.Fatal("inspection output lacks debt boundary", out.String())
			}
			if (kind == "missing" || kind == "traversal" || kind == "apply" || kind == "extra-arg") && calls != 0 {
				t.Fatal("invalid request reached host inspection")
			}
		})
	}
}

func TestAPKRemovalPublicManagerInspectionSelectorAndAuthority(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, kind := range []string{"inspect", "empty-attempt", "candidate-only", "intent-only", "partial-acquisition", "both-selectors", "empty-selector", "uppercase", "traversal", "apply", "extra-arg", "callback-error", "nil-review", "wrong-schema", "wrong-candidate", "missing-debt", "mutation", "recovery", "consumer", "custody", "tail-authenticated", "release-authenticated", "unknown-state", "wrong-count", "false-closure", "wrong-package"} {
		t.Run(kind, func(t *testing.T) {
			calls, originalCalls := 0, 0
			cmd := newAPKRemovalInspectionCommandWithManager(func(context.Context, string) (*system.APKRemovalRecoveryReview, error) {
				originalCalls++
				return nil, errors.New("wrong original route")
			}, func(ctx context.Context, got string) (*system.APKRemovalManagerReview, error) {
				calls++
				if ctx == nil || got != digest {
					t.Fatal("unbound manager inspection")
				}
				review := &system.APKRemovalManagerReview{Schema: "syswarden-apk-removal-manager-review/v1", CandidateSHA256: digest, PackageName: "syswarden-base", State: "released-retained-recorded", CandidateObserved: true, IntentObserved: true, CreatedReceipts: 2, AcquiredReceipts: 2, OwnerDescriptorClosureRecorded: true, RecoveryRequired: true}
				switch kind {
				case "empty-attempt":
					review.State, review.PackageName, review.CandidateObserved, review.IntentObserved, review.CreatedReceipts, review.AcquiredReceipts, review.OwnerDescriptorClosureRecorded = "attempt-directory-only", "", false, false, 0, 0, false
				case "candidate-only":
					review.State, review.IntentObserved, review.CreatedReceipts, review.AcquiredReceipts, review.OwnerDescriptorClosureRecorded = "candidate-only", false, 0, 0, false
				case "intent-only":
					review.State, review.CreatedReceipts, review.AcquiredReceipts, review.OwnerDescriptorClosureRecorded = "intent-only", 0, 0, false
				case "partial-acquisition":
					review.State, review.CreatedReceipts, review.AcquiredReceipts, review.OwnerDescriptorClosureRecorded = "acquisition-recorded", 1, 0, false
				case "callback-error":
					return nil, errors.New("retained bytes refused")
				case "nil-review":
					return nil, nil
				case "wrong-schema":
					review.Schema = "syswarden-apk-removal-recovery-review/v1"
				case "wrong-candidate":
					review.CandidateSHA256 = strings.Repeat("b", 64)
				case "missing-debt":
					review.RecoveryRequired = false
				case "mutation":
					review.MutationAuthorized = true
				case "recovery":
					review.RecoveryAuthorized = true
				case "consumer":
					review.ConsumerExclusion = true
				case "custody":
					review.LiveCustody = true
				case "tail-authenticated":
					review.TailIndependentlyAuthenticated = true
				case "release-authenticated":
					review.OriginalReleaseAuthenticated = true
				case "unknown-state":
					review.State = "recovered"
				case "wrong-count":
					review.CreatedReceipts = 3
				case "false-closure":
					review.OwnerDescriptorClosureRecorded = false
				case "wrong-package":
					review.PackageName = "unrelated"
				}
				return review, nil
			})
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			args := []string{"--manager-candidate-sha256", digest}
			switch kind {
			case "both-selectors":
				args = append(args, "--original-sha256", digest)
			case "empty-selector":
				args[1] = ""
			case "uppercase":
				args[1] = strings.ToUpper(digest)
			case "traversal":
				args[1] = "../" + digest
			case "apply":
				args = append(args, "--apply")
			case "extra-arg":
				args = append(args, "remove")
			}
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(t.Context())
			valid := kind == "inspect" || kind == "empty-attempt" || kind == "candidate-only" || kind == "intent-only" || kind == "partial-acquisition"
			if (err == nil) != valid || originalCalls != 0 {
				t.Fatal("manager selector escaped its read-only boundary", kind, err)
			}
			if valid && (calls != 1 || !strings.Contains(out.String(), "Recovery remains required") || !strings.Contains(out.String(), `"tail_independently_authenticated": false`) || !strings.Contains(out.String(), `"live_custody": false`) || !strings.Contains(out.String(), `"mutation_authorized": false`)) {
				t.Fatal("manager report lacks incomplete-debt scope", out.String())
			}
			if (kind == "both-selectors" || kind == "empty-selector" || kind == "uppercase" || kind == "traversal" || kind == "apply" || kind == "extra-arg") && calls != 0 {
				t.Fatal("invalid selector reached host inspection")
			}
		})
	}
}
