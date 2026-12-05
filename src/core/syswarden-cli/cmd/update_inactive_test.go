package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"syswarden-cli/pkg/system"
	"testing"
)

func TestInactiveAPKCommandsKeepReviewExecutionAndRecoverySeparate(t *testing.T) {
	digest := strings.Repeat("a", 64)
	approved := strings.Repeat("b", 64)
	cases := []struct {
		name      string
		args      []string
		operation string
		wantError bool
	}{
		{"prepare", []string{"prepare"}, "prepare", false},
		{"offline", []string{"prepare", "--qualification-bundle", "/root/bundle", "--candidate-version", "v5.00.0"}, "prepare", false},
		{"review", []string{"review", digest}, "review", false},
		{"review-historical-launchers", []string{"review", digest}, "review", false},
		{"apply", []string{"apply", digest}, "apply", false},
		{"recovery-review", []string{"recover", digest}, "recover", false},
		{"recovery-approval", []string{"recover", digest, "--approve", approved}, "recover", false},
		{"empty-bundle", []string{"prepare", "--qualification-bundle="}, "", true},
		{"missing-version", []string{"prepare", "--qualification-bundle", "/root/bundle"}, "", true},
		{"missing-bundle", []string{"prepare", "--candidate-version", "v5.00.0"}, "", true},
		{"empty-version", []string{"prepare", "--qualification-bundle", "/root/bundle", "--candidate-version="}, "", true},
		{"unknown-argument", []string{"prepare", "extra"}, "", true},
		{"missing-digest", []string{"review"}, "", true},
		{"upper-digest", []string{"apply", strings.Repeat("A", 64)}, "", true},
		{"digest-path", []string{"apply", "/tmp/" + digest}, "", true},
		{"extra-digest", []string{"apply", digest, digest}, "", true},
		{"no-implicit-approval", []string{"recover", digest, "--approve="}, "", true},
		{"bad-approval", []string{"recover", digest, "--approve", "abc"}, "", true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			calls := []string{}
			operations := inactiveAPKOperations{
				prepare: func(_ context.Context, bundle, version string) error {
					calls = append(calls, "prepare")
					if test.name == "offline" && (bundle != "/root/bundle" || version != "v5.00.0") {
						t.Fatal("offline selectors changed")
					}
					return &system.APKTransitionApprovalRequiredError{PlanSHA256: digest, Directory: "/var/backups/syswarden-apk-transitions-v1/" + digest}
				},
				review: func(_ context.Context, value string) (*system.APKTransitionExecutionReview, error) {
					calls = append(calls, "review")
					if value != digest {
						t.Fatal("preparation changed")
					}
					return &system.APKTransitionExecutionReview{RetiresHistoricalLaunchers: test.name == "review-historical-launchers", PlanSHA256: approved, PreparationSHA256: digest, Directory: "/private/proposal"}, nil
				},
				apply: func(_ context.Context, value string) error {
					calls = append(calls, "apply")
					if value != digest {
						t.Fatal("execution approval changed")
					}
					return nil
				},
				recover: func(_ context.Context, value, approval string) (*system.APKInactiveRecoveryReview, error) {
					calls = append(calls, "recover")
					if value != digest || test.name == "recovery-review" && approval != "" || test.name == "recovery-approval" && approval != approved {
						t.Fatal("recovery selectors changed")
					}
					return &system.APKInactiveRecoveryReview{SHA256: approved, Record: []byte("{}\n")}, nil
				},
			}
			command := newInactiveAPKUpdateCommand(operations)
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			command.SetArgs(test.args)
			err := command.ExecuteContext(t.Context())
			if (err != nil) != test.wantError {
				t.Fatal("unexpected command result", err)
			}
			if test.operation == "" && len(calls) != 0 || test.operation != "" && (len(calls) != 1 || calls[0] != test.operation) {
				t.Fatal("unsafe command routing", calls)
			}
			if test.name == "review" || test.name == "review-historical-launchers" {
				transferred := strings.Contains(output.String(), "/usr/local/bin/syswarden and /usr/local/bin/syswarden-tui") && strings.Contains(output.String(), "retire only their reviewed filesystem generations")
				if transferred != (test.name == "review-historical-launchers") {
					t.Fatal("review reports the wrong launcher removal scope", output.String())
				}
			}
			if test.name == "review" && !strings.Contains(output.String(), "No package transaction performed") {
				t.Fatal("review claims execution", output.String())
			}
			if test.name == "recovery-review" && !strings.Contains(output.String(), "No recovery performed") {
				t.Fatal("review claims recovery", output.String())
			}
		})
	}
}

func TestInactiveAPKCommandsRefuseCancellationAndIncompleteSuccess(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, scenario := range []string{"cancel", "nil-review", "wrong-preparation", "nil-recovery", "wrong-recovery", "failure"} {
		t.Run(scenario, func(t *testing.T) {
			calls := 0
			sentinel := errors.New("inert refused operation")
			op := inactiveAPKOperations{review: func(context.Context, string) (*system.APKTransitionExecutionReview, error) {
				calls++
				if scenario == "failure" {
					return nil, sentinel
				}
				if scenario == "wrong-preparation" {
					return &system.APKTransitionExecutionReview{PlanSHA256: digest, PreparationSHA256: strings.Repeat("b", 64)}, nil
				}
				return nil, nil
			}, recover: func(context.Context, string, string) (*system.APKInactiveRecoveryReview, error) {
				calls++
				if scenario == "wrong-recovery" {
					return &system.APKInactiveRecoveryReview{SHA256: strings.Repeat("b", 64), Record: []byte("{}\n")}, nil
				}
				return nil, nil
			}}
			args := []string{"review", digest}
			if strings.Contains(scenario, "recovery") {
				args = []string{"recover", digest, "--approve", digest}
			}
			command := newInactiveAPKUpdateCommand(op)
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			command.SetArgs(args)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "cancel" {
				cancel()
			}
			err := command.ExecuteContext(ctx)
			if err == nil || scenario == "cancel" && calls != 0 || scenario == "failure" && !errors.Is(err, sentinel) {
				t.Fatal("unsafe command success", err, calls)
			}
		})
	}
}

func TestInactiveAPKCommandsNeverRunAutomaticHostPreparation(t *testing.T) {
	setAPKReviewSelectors(t, nil)
	previousRecovery, previousInit, previousRemoval, previousWireGuard, previousEdit := recoverPendingFirewallTransactionHook, initConfigHook, inspectRemovalTombstone, preflightWireGuardPolicyTransition, refusePendingModuleEditHook
	t.Cleanup(func() {
		recoverPendingFirewallTransactionHook, initConfigHook, inspectRemovalTombstone, preflightWireGuardPolicyTransition, refusePendingModuleEditHook = previousRecovery, previousInit, previousRemoval, previousWireGuard, previousEdit
	})
	mutations, guards := 0, 0
	recoverPendingFirewallTransactionHook = func() error { mutations++; return nil }
	initConfigHook = func() { mutations++ }
	inspectRemovalTombstone = func() (bool, error) { guards++; return false, nil }
	preflightWireGuardPolicyTransition = func() error { return nil }
	refusePendingModuleEditHook = func() error { return nil }
	for _, name := range []string{"prepare", "review", "apply", "recover"} {
		command, _, err := rootCmd.Find([]string{"update", "inactive", name})
		if err != nil {
			t.Fatal(err)
		}
		if err := rootCmd.PersistentPreRunE(command, nil); err != nil {
			t.Fatal(err)
		}
		if commandAllowedDuringRemoval(command) {
			t.Fatal("inactive command bypasses removal refusal")
		}
	}
	if mutations != 0 || guards != 4 {
		t.Fatal("automatic preparation ran", mutations, guards)
	}
	inspectRemovalTombstone = func() (bool, error) { return true, nil }
	command, _, _ := rootCmd.Find([]string{"update", "inactive", "apply"})
	if err := rootCmd.PersistentPreRunE(command, nil); err == nil {
		t.Fatal("inactive execution bypassed removal barrier")
	}
}

func TestInactiveAPKPreparationReportsOnlyCompleteRetainedProposal(t *testing.T) {
	digest := strings.Repeat("a", 64)
	prepared := &system.APKTransitionApprovalRequiredError{PlanSHA256: digest, Directory: "/var/backups/syswarden-apk-transitions-v1/" + digest}
	for _, test := range []struct {
		name      string
		result    error
		wantError bool
	}{
		{"retained", prepared, false},
		{"no-retained-result", nil, true},
		{"single-joined", errors.Join(prepared, nil), false},
		{"wrapped", fmt.Errorf("preparation: %w", errors.Join(prepared, nil)), false},
		{"cancelled", errors.Join(prepared, context.Canceled), true},
		{"closure-failed", errors.Join(prepared, errors.New("custody close failed")), true},
		{"unrelated", errors.New("unrelated failure"), true},
		{"invalid-digest", &system.APKTransitionApprovalRequiredError{PlanSHA256: "invalid", Directory: prepared.Directory}, true},
		{"invalid-directory", &system.APKTransitionApprovalRequiredError{PlanSHA256: digest, Directory: "/tmp/untrusted"}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls, applied := 0, false
			command := newInactiveAPKUpdateCommand(inactiveAPKOperations{
				prepare: func(context.Context, string, string) error { calls++; return test.result },
				apply:   func(context.Context, string) error { applied = true; return nil },
			})
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			command.SetArgs([]string{"prepare"})
			err := command.ExecuteContext(t.Context())
			if (err != nil) != test.wantError || calls != 1 || applied {
				t.Fatal("incorrect preparation result", err, calls, applied)
			}
			if !test.wantError && (!strings.Contains(output.String(), "Preparation SHA-256: "+digest) || !strings.Contains(output.String(), "No package transaction performed")) {
				t.Fatal("missing separate preparation review", output.String())
			}
			if test.wantError && strings.Contains(output.String(), "Preparation SHA-256:") {
				t.Fatal("failed preparation was advertised for approval", output.String())
			}
		})
	}
}
