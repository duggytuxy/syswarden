//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/cronstate"
)

type cronRecoveryReviewFixture struct {
	review cronstate.RecoveryReview
	calls  int
}

func (f *cronRecoveryReviewFixture) Review() cronstate.RecoveryReview { return f.review }
func (f *cronRecoveryReviewFixture) Apply(_ context.Context, id string, preflight func() error) error {
	f.calls++
	if id != f.review.SHA256 {
		return errors.New("wrong approval passed to scheduling recovery")
	}
	return preflight()
}

func TestCronRecoveryReviewRequiresExactApprovalAndLifecycleBarrier(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, action := range []string{"restore_original_schedule", "finish_committed_cleanup", "discard_unpublished_candidate"} {
		for _, choice := range []string{"preview", "approve", "wrong", "blocked"} {
			t.Run(action+"/"+choice, func(t *testing.T) {
				preserveConfigMenuPreflightHooks(t)
				preflightWireGuardPolicyTransition = func() error { return nil }
				inspectRemovalTombstone = func() (bool, error) { return false, nil }
				refusePendingFirewallTransactionHook = func() error { return nil }
				fixture := &cronRecoveryReviewFixture{review: cronstate.RecoveryReview{Pending: true, Action: action, SHA256: id}}
				command := &cobra.Command{Use: "recover-cron"}
				command.SetContext(context.Background())
				var output bytes.Buffer
				command.SetOut(&output)
				approval := id
				switch choice {
				case "preview":
					approval = ""
				case "wrong":
					approval = strings.Repeat("b", 64)
				case "blocked":
					refusePendingFirewallTransactionHook = func() error { return errors.New("pending firewall recovery") }
				}
				command.Flags().String("approve-plan", approval, "")
				err := reviewCronRecovery(command, fixture)
				if (err == nil) != (choice == "approve") {
					t.Fatalf("unexpected review result: %v", err)
				}
				wantCalls := 0
				if choice == "approve" || choice == "blocked" {
					wantCalls = 1
				}
				if fixture.calls != wantCalls {
					t.Fatal("recovery bypassed exact approval", fixture.calls)
				}
				if !strings.Contains(output.String(), "administrator root crontab") || !strings.Contains(output.String(), id) {
					t.Fatal("review omitted effects or exact authority")
				}
				if strings.Contains(output.String(), "recovery completed") != (choice == "approve") {
					t.Fatal("completion does not match applied recovery")
				}
			})
		}
	}
}

func TestCronRecoveryAbsentAndUnsupportedEvidenceDoesNotApply(t *testing.T) {
	for _, test := range []struct {
		pending          bool
		action, approval string
		wantError        bool
	}{
		{false, "none", "", false}, {false, "none", "stale", true}, {true, "unknown", "digest", true},
	} {
		fixture := &cronRecoveryReviewFixture{review: cronstate.RecoveryReview{Pending: test.pending, Action: test.action, SHA256: "digest"}}
		command := &cobra.Command{Use: "recover-cron"}
		command.Flags().String("approve-plan", test.approval, "")
		var output bytes.Buffer
		command.SetOut(&output)
		err := reviewCronRecovery(command, fixture)
		if (err != nil) != test.wantError || fixture.calls != 0 {
			t.Fatal("absent or unsupported recovery applied", err)
		}
	}
}

func TestCronRecoveryRouteRemainsReadOnlyBeforeExplicitApply(t *testing.T) {
	preserveConfigMenuPreflightHooks(t)
	if commandRequiresAutomaticConfigLoad(configCronRecoveryCmd) || commandRequiresEarlyFirewallRecovery(configCronRecoveryCmd) {
		t.Fatal("cron review acquired implicit mutation")
	}
	inspectRemovalTombstone = func() (bool, error) { return true, nil }
	preflightWireGuardPolicyTransition = func() error { return nil }
	refusePendingFirewallTransactionHook = func() error { t.Fatal("pending removal crossed recovery inspection barrier"); return nil }
	if err := rootCmd.PersistentPreRunE(configCronRecoveryCmd, nil); err == nil || !strings.Contains(err.Error(), "removal is incomplete") {
		t.Fatal("cron recovery bypassed removal barrier", err)
	}
	if !commandRequiresAutomaticConfigLoad(syntheticCommandPath("config", "recover-cron")) {
		t.Fatal("same-named command acquired exact recovery exemption")
	}
}
