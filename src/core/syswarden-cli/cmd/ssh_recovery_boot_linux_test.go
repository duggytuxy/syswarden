//go:build linux

package cmd

import (
	"context"
	"errors"
	"strings"
	"syswarden-cli/pkg/sshpolicy"
	"testing"
)

func TestSSHRecoveryBootCLIRejectsIncompleteApprovals(t *testing.T) {
	plan := strings.Repeat("a", 64)
	for _, flags := range [][]string{{"--plan-sha256", plan, "--witness-sha256", ""}, {"--plan-sha256", plan, "--approve-plan", "bad"}, {"--plan-sha256", "not-a-plan"}} {
		cmd := newSSHRecoveryBootCommand(func(context.Context, string, string, string) (sshpolicy.RecoveryBootSummary, error) {
			t.Fatal("invalid input reached trusted operation")
			return sshpolicy.RecoveryBootSummary{}, errors.New("unexpected call")
		})
		cmd.SetArgs(flags)
		cmd.SetContext(t.Context())
		if err := cmd.Execute(); err == nil {
			t.Fatal("invalid review accepted", flags)
		}
	}
}
