//go:build linux && amd64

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

func TestAPKPreparationRecoveryCommandSelection(t *testing.T) {
	commit, approval := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"inspect-preparation", "--record-sha256", commit}, "inspect"},
		{[]string{"finish-preparation", "--commit-sha256", commit, "--approve", approval}, "finish"},
		{[]string{"inspect-preparation", "--record-sha256", strings.ToUpper(commit)}, ""},
		{[]string{"inspect-preparation", "--record-sha256", commit, "--approve", approval}, ""},
		{[]string{"finish-preparation", "--commit-sha256", commit}, ""},
		{[]string{"finish-preparation", "--commit-sha256", commit, "--approve", approval, "extra"}, ""},
		{[]string{"finish-preparation", "--commit-sha256", commit, "--approve", approval, "--config", "/tmp/elsewhere"}, ""},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			called := ""
			inspect, finish := newAPKPreparationRecoveryCommands(func(ctx context.Context, got string) (*system.APKPreparationInterruptionReview, error) {
				called = "inspect"
				if got != commit {
					t.Fatal(got)
				}
				return &system.APKPreparationInterruptionReview{Schema: "syswarden-apk-preparation-interruption-review/v1", CommitSHA256: commit, ApprovalSHA256: approval}, nil
			}, func(ctx context.Context, gotCommit, gotApproval string) error {
				called = "finish"
				if gotCommit != commit || gotApproval != approval {
					t.Fatal(gotCommit, gotApproval)
				}
				return nil
			})
			parent := &cobra.Command{Use: "apk", SilenceUsage: true, SilenceErrors: true}
			parent.PersistentFlags().String("config", "", "")
			parent.AddCommand(inspect, finish)
			var output bytes.Buffer
			parent.SetOut(&output)
			parent.SetErr(&output)
			parent.SetArgs(test.args)
			err := parent.ExecuteContext(t.Context())
			if called != test.want || (err != nil) != (test.want == "") {
				t.Fatal(called, err)
			}
			if called == "inspect" && !strings.Contains(output.String(), "--approve "+approval) {
				t.Fatal("missing digest-bound recovery command", output.String())
			}
		})
	}
}

func TestAPKPreparationRecoveryDebtExceptionUsesExactCommand(t *testing.T) {
	oldNative, oldRemoval := verifyAPKPreparationRecoveryOtherDebtHook, verifyAPKRemovalDebtHook
	t.Cleanup(func() { verifyAPKPreparationRecoveryOtherDebtHook, verifyAPKRemovalDebtHook = oldNative, oldRemoval })
	refused, ordinary := errors.New("other native debt"), errors.New("preparation debt")
	verifyAPKPreparationRecoveryOtherDebtHook = func(context.Context) error { return refused }
	verifyAPKRemovalDebtHook = func(context.Context) error { return ordinary }
	for _, test := range []struct {
		path string
		want *cobra.Command
		err  error
	}{{"inspect-preparation", registeredAPKPreparationInspection, nil}, {"finish-preparation", registeredAPKPreparationRecovery, refused}} {
		got, _, err := rootCmd.Find([]string{"recover-removal", "apk", test.path})
		if err != nil || got == nil || got != test.want || !errors.Is(rootCmd.PersistentPreRunE(got, nil), test.err) {
			t.Fatal(test.path, err)
		}
		if err := enforceNativeUpdateDebt(&cobra.Command{Use: test.path}); !errors.Is(err, ordinary) {
			t.Fatal("unregistered command acquired a startup exception", err)
		}
	}
}
