//go:build linux

package cmd

import (
	"bytes"
	"context"
	"strings"
	"syswarden-cli/pkg/sshpolicy"
	"testing"

	"github.com/spf13/cobra"
)

func TestSSHRetirementRecoveryRequiresSeparateCurrentReview(t *testing.T) {
	for _, scenario := range []string{"inspect", "absent", "apply", "invalid-approval", "empty-approval", "invalid-selector", "custom-config", "false-access-claim", "false-completion"} {
		t.Run(scenario, func(t *testing.T) {
			selected, approved := strings.Repeat("a", 64), strings.Repeat("b", 64)
			inspectCalls, applyCalls := 0, 0
			command := newSSHRetirementRecoveryCommand(func(ctx context.Context, digest string) (sshpolicy.RetirementRecovery, error) {
				inspectCalls++
				if digest != selected || ctx.Err() != nil {
					t.Fatal("fixed-store selector lost")
				}
				result := sshpolicy.RetirementRecovery{Schema: 1, Operation: "finish-private-archive", Pending: true, RecoveryRequired: true, RetirementSHA256: selected, ApprovalSHA256: approved}
				if scenario == "absent" {
					result = sshpolicy.RetirementRecovery{Schema: 1, Operation: "finish-private-archive"}
				}
				if scenario == "false-access-claim" {
					result.CurrentAccessVerified = true
				}
				return result, nil
			}, func(ctx context.Context, digest, review string) (sshpolicy.RetirementRecovery, error) {
				applyCalls++
				if digest != selected || review != approved || ctx.Err() != nil {
					t.Fatal("archival review lost")
				}
				result := sshpolicy.RetirementRecovery{Schema: 1, Operation: "finish-private-archive", ArchivalComplete: true}
				if scenario == "false-completion" {
					result.ArchivalComplete = false
				}
				return result, nil
			})
			root := &cobra.Command{Use: "syswarden", SilenceErrors: true, SilenceUsage: true}
			root.PersistentFlags().String("config", "", "fixture")
			policy := &cobra.Command{Use: "ssh-policy"}
			policy.AddCommand(command)
			root.AddCommand(policy)
			args := []string{"ssh-policy", "recover-retirement", "--retirement-sha256", selected}
			apply := scenario == "apply" || scenario == "false-completion" || scenario == "invalid-approval" || scenario == "empty-approval"
			if apply {
				value := approved
				if scenario == "invalid-approval" {
					value = "invalid"
				}
				if scenario == "empty-approval" {
					value = ""
				}
				args = append(args, "--approve-plan", value)
			}
			if scenario == "invalid-selector" {
				args[3] = "../outside"
			}
			if scenario == "custom-config" {
				args = append(args, "--config", "/unused/config.toml")
			}
			var out bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&out)
			root.SetArgs(args)
			err := root.ExecuteContext(t.Context())
			good := scenario == "inspect" || scenario == "absent" || scenario == "apply"
			if good && err != nil {
				t.Fatal(out.String(), err)
			}
			if !good && err == nil {
				t.Fatal("unsafe archive result accepted", out.String())
			}
			if readOnlySSHPolicyCommand(command) == apply || !isolatedSSHPolicyCommand(command) {
				t.Fatal("archive command entered wrong global dispatch")
			}
			if scenario == "invalid-approval" || scenario == "empty-approval" || scenario == "invalid-selector" || scenario == "custom-config" {
				if inspectCalls+applyCalls != 0 {
					t.Fatal("malformed input reached protected storage")
				}
			}
			if good && (!strings.Contains(out.String(), `"current_access_verified":false`) || inspectCalls+applyCalls != 1) {
				t.Fatal("custody result failed explicit access distinction", out.String())
			}
		})
	}
}
