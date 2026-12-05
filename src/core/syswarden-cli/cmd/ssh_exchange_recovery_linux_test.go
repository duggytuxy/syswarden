//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syswarden-cli/pkg/sshpolicy"
	"testing"

	"github.com/spf13/cobra"
)

func TestSSHExchangeRecoveryInspectionIsReadOnlyAndDigestBound(t *testing.T) {
	for _, scenario := range []string{"valid", "invalid-plan", "custom-config", "adapter-error", "incomplete-preview"} {
		t.Run(scenario, func(t *testing.T) {
			plan, recovery, enrollment := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
			calls := 0
			command := newSSHExchangeRecoveryInspectionCommand(func(ctx context.Context, p, r, e string) (sshpolicy.RestorationExchangeRecoveryPreview, error) {
				calls++
				if p != plan || r != recovery || e != enrollment || ctx.Err() != nil {
					t.Fatal("inspection lost independently reviewed inputs")
				}
				preview := sshpolicy.RestorationExchangeRecoveryPreview{Schema: 1, PlanSHA256: p, RecoverySHA256: r, Generation: 1,
					GenerationSHA256: strings.Repeat("d", 64), PreviousRecords: map[string]string{"restoration-access-issuance.json": strings.Repeat("e", 64)}, RecoveryRequired: true}
				if scenario == "adapter-error" {
					return preview, errors.New("synthetic inspection failure")
				}
				if scenario == "incomplete-preview" {
					preview.PreviousRecords = nil
				}
				return preview, nil
			})
			root := &cobra.Command{Use: "syswarden", SilenceErrors: true, SilenceUsage: true}
			root.PersistentFlags().String("config", "", "fixture")
			policy := &cobra.Command{Use: "ssh-policy"}
			policy.AddCommand(command)
			root.AddCommand(policy)
			if !readOnlySSHPolicyCommand(command) || !isolatedSSHPolicyCommand(command) {
				t.Fatal("inspection entered configuration activation dispatch")
			}
			args := []string{"ssh-policy", "inspect-restoration-exchange", "--plan-sha256", plan, "--recovery-sha256", recovery, "--enrollment-sha256", enrollment}
			if scenario == "invalid-plan" {
				args[3] = "invalid"
			}
			if scenario == "custom-config" {
				args = append(args, "--config", "/unused/custom.toml")
			}
			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(&output)
			root.SetArgs(args)
			err := root.ExecuteContext(t.Context())
			if scenario == "valid" {
				if err != nil || calls != 1 || !strings.Contains(output.String(), `"generation_sha256"`) {
					t.Fatal(output.String(), calls, err)
				}
			} else if err == nil {
				t.Fatal("unsafe inspection accepted", scenario)
			}
			if (scenario == "invalid-plan" || scenario == "custom-config") && calls != 0 {
				t.Fatal("invalid selector reached inspection")
			}
		})
	}
}

func TestSSHExchangeRecoveryExplicitSelectionPrecedesExchangeFiles(t *testing.T) {
	for _, scenario := range []string{"valid", "invalid", "empty", "unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "exchange")
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
			calls := 0
			stop := errors.New("synthetic selected adapter stop")
			var operation sshExchangeRecoveryOperation = func(ctx context.Context, plan, recovery, enrollment, generation string, exchange sshpolicy.ActivationExchange) (sshpolicy.ActivationCompletion, error) {
				calls++
				if generation != strings.Repeat("d", 64) || plan != strings.Repeat("a", 64) || recovery != strings.Repeat("b", 64) || enrollment != strings.Repeat("c", 64) || ctx.Err() != nil || exchange.Approve == nil || exchange.Authenticate == nil {
					t.Fatal("explicit generation approval was not passed to the selected adapter")
				}
				return sshpolicy.ActivationCompletion{RecoveryRequired: true}, stop
			}
			if scenario == "unavailable" {
				operation = nil
			}
			command := newSSHCompletionCommandWithRecovery(true, func(context.Context, string, string, string, sshpolicy.ActivationExchange) (sshpolicy.ActivationCompletion, error) {
				t.Fatal("explicit generation fell through to ordinary restoration")
				return sshpolicy.ActivationCompletion{}, nil
			}, operation)
			root := &cobra.Command{Use: "syswarden", SilenceErrors: true, SilenceUsage: true}
			policy := &cobra.Command{Use: "ssh-policy"}
			policy.AddCommand(command)
			root.AddCommand(policy)
			digest := strings.Repeat("d", 64)
			if scenario == "invalid" {
				digest = "invalid"
			}
			if scenario == "empty" {
				digest = ""
			}
			root.SetArgs([]string{"ssh-policy", "restore-accepted", "--plan-sha256", strings.Repeat("a", 64), "--recovery-sha256", strings.Repeat("b", 64),
				"--enrollment-sha256", strings.Repeat("c", 64), "--exchange-dir", directory, "--exchange-recovery-sha256", digest})
			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(&output)
			err := root.ExecuteContext(t.Context())
			if scenario == "valid" {
				if !errors.Is(err, stop) || calls != 1 {
					t.Fatal(calls, err)
				}
			} else {
				entries, readErr := os.ReadDir(directory)
				if err == nil || calls != 0 || readErr != nil || len(entries) != 0 {
					t.Fatal("invalid recovery selector touched the exchange", calls, entries, err, readErr)
				}
			}
		})
	}
}
