//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/sshpolicy"
)

func completionCommandFixture(operation sshCompletionOperation, restored bool) *cobra.Command {
	root := &cobra.Command{Use: "syswarden", SilenceErrors: true, SilenceUsage: true}
	root.PersistentFlags().String("config", "", "fixture")
	policy := newSSHPolicyCommand(nil, nil, nil)
	policy.AddCommand(newSSHCompletionCommand(restored, operation))
	root.AddCommand(policy)
	return root
}

func publishSSHCompletionTestInput(directory, name string, wire []byte) error {
	stage := filepath.Join(directory, ".incoming-"+name)
	if err := os.WriteFile(stage, wire, 0600); err != nil {
		return err
	}
	return os.Rename(stage, filepath.Join(directory, name))
}

func readSSHCompletionTestFile(directory, name string) (wire []byte, err error) {
	switch name {
	case "request.json", "delivery.json", "approved-request.sha256", "receipt.json":
	default:
		return nil, errors.New("fixture filename is outside the closed exchange contract")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return root.ReadFile(name)
}

func TestSSHCompletionExchangeRequiresExactApprovalAndIndependentReceipt(t *testing.T) {
	for _, scenario := range []string{"activate", "restore", "wrong-approval", "missing-receipt", "tampered-receipt", "incomplete-acceptance", "unretired-restore", "adapter-error"} {
		t.Run(scenario, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "exchange")
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
			plan, enrollment, recovery := strings.Repeat("a", 64), strings.Repeat("b", 64), ""
			restored := scenario == "restore" || scenario == "unretired-restore"
			if restored {
				recovery = strings.Repeat("c", 64)
			}
			request := []byte(`{"private_request":"fixture"}`)
			requestDigest := sshAccessDigest(request)
			receipt := []byte(`{"signed_receipt":"adapter-verifies-signature"}`)
			controllerDone := make(chan error, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			go func() {
				wait := func(name string) error {
					ticker := time.NewTicker(5 * time.Millisecond)
					defer ticker.Stop()
					for {
						raw, err := readSSHCompletionTestFile(directory, name)
						if err == nil && len(raw) > 0 {
							return nil
						}
						select {
						case <-ctx.Done():
							return ctx.Err()
						case <-ticker.C:
						}
					}
				}
				if err := wait("request.json"); err != nil {
					controllerDone <- err
					return
				}
				approval := requestDigest + "\n"
				if scenario == "wrong-approval" {
					approval = strings.Repeat("d", 64) + "\n"
				}
				if err := publishSSHCompletionTestInput(directory, "approved-request.sha256", []byte(approval)); err != nil {
					controllerDone <- err
					return
				}
				if scenario == "wrong-approval" {
					controllerDone <- nil
					return
				}
				if err := wait("delivery.json"); err != nil {
					controllerDone <- err
					return
				}
				if scenario == "missing-receipt" {
					cancel()
					controllerDone <- nil
					return
				}
				controllerDone <- publishSSHCompletionTestInput(directory, "receipt.json", receipt)
			}()
			operation := func(operationContext context.Context, p, r, e string, exchange sshpolicy.ActivationExchange) (sshpolicy.ActivationCompletion, error) {
				if p != plan || r != recovery || e != enrollment {
					t.Fatal("incorrect approved bindings")
				}
				operationName := "activate"
				if restored {
					operationName = "restore-original"
				}
				partial := sshpolicy.ActivationCompletion{Schema: 1, Operation: operationName, PlanSHA256: p, RecoverySHA256: r, Transaction: strings.Repeat("e", 64), RecoveryRequired: true}
				approved, err := exchange.Approve(operationContext, sshpolicy.AccessRequestPreview{Request: request, RequestSHA256: requestDigest, RecoveryRequired: true})
				if err != nil {
					return partial, err
				}
				if approved != requestDigest {
					t.Fatal("promoted a different approval")
				}
				received, err := exchange.Authenticate(operationContext, sshpolicy.AccessChallengePublication{Transaction: partial.Transaction, IssuanceSHA256: strings.Repeat("f", 64), IssuanceImageSHA256: strings.Repeat("1", 64), IssuanceDurable: true, Request: request, Challenge: []byte("private challenge"), RecoveryRequired: true})
				if err != nil {
					return partial, err
				}
				if !bytes.Equal(received, receipt) {
					t.Fatal("receipt changed before verification")
				}
				if scenario == "adapter-error" {
					return partial, errors.New("independent signature refused")
				}
				partial.PublicationDurable = true
				partial.ReloadIntentDurable = true
				partial.ReloadObservationDurable = true
				partial.IssuanceDurable = true
				partial.ReceiptDurable = true
				partial.AcceptanceDurable = true
				partial.Accepted = true
				partial.EvidenceRetired = restored && scenario != "unretired-restore"
				partial.RecoveryRequired = false
				partial.BuildSHA256 = strings.Repeat("2", 64)
				partial.AcceptanceSHA256 = strings.Repeat("3", 64)
				if scenario == "incomplete-acceptance" {
					partial.AcceptanceDurable = false
				}
				if scenario == "tampered-receipt" {
					if err := publishSSHCompletionTestInput(directory, "receipt.json", receipt); err != nil {
						t.Fatal(err)
					}
				}
				return partial, nil
			}
			root := completionCommandFixture(operation, restored)
			root.SetContext(ctx)
			name := "activate"
			if restored {
				name = "restore-accepted"
			}
			args := []string{"ssh-policy", name, "--plan-sha256", plan, "--enrollment-sha256", enrollment, "--exchange-dir", directory}
			if restored {
				args = append(args, "--recovery-sha256", recovery)
			}
			root.SetArgs(args)
			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(&output)
			err := root.Execute()
			cancel()
			if controllerErr := <-controllerDone; controllerErr != nil {
				t.Fatal(controllerErr)
			}
			positive := scenario == "activate" || scenario == "restore"
			if (err == nil) != positive {
				t.Fatalf("result error=%v, expected success=%t", err, positive)
			}
			if !positive && strings.Contains(output.String(), `"accepted":true`) {
				t.Fatal("unverified result announced acceptance")
			}
			if strings.Contains(output.String(), "private_request") || strings.Contains(output.String(), "private challenge") || strings.Contains(output.String(), "signed_receipt") {
				t.Fatal("private exchange bytes printed")
			}
		})
	}
}

func TestSSHCompletionRejectsStaleFilesBeforeTargetEffects(t *testing.T) {
	for _, name := range []string{"request.json", "delivery.json", "approved-request.sha256", "receipt.json"} {
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "exchange")
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, name), []byte("previous evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			called := false
			root := completionCommandFixture(func(context.Context, string, string, string, sshpolicy.ActivationExchange) (sshpolicy.ActivationCompletion, error) {
				called = true
				return sshpolicy.ActivationCompletion{}, nil
			}, false)
			root.SetArgs([]string{"ssh-policy", "activate", "--plan-sha256", strings.Repeat("a", 64), "--enrollment-sha256", strings.Repeat("b", 64), "--exchange-dir", directory})
			if err := root.Execute(); err == nil || called {
				t.Fatal("stale exchange reached target effects")
			}
			raw, err := readSSHCompletionTestFile(directory, name)
			if err != nil || string(raw) != "previous evidence" {
				t.Fatal("previous evidence changed", err)
			}
		})
	}
}

func TestSSHCompletionRemainsMutatingAndInputIsolated(t *testing.T) {
	for _, restored := range []bool{false, true} {
		root := completionCommandFixture(nil, restored)
		name := "activate"
		if restored {
			name = "restore-accepted"
		}
		command, _, err := root.Find([]string{"ssh-policy", name})
		if err != nil {
			t.Fatal(err)
		}
		if !isolatedSSHPolicyCommand(command) || readOnlySSHPolicyCommand(command) || sshAccessControllerCommand(command) || commandRequiresAutomaticConfigLoad(command) || commandRequiresEarlyFirewallRecovery(command) {
			t.Fatal("incorrect SSH completion command boundary")
		}
	}
}
