//go:build linux

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"syswarden-cli/pkg/system"
)

func nativeRepairCommandReview(record string) *system.NativeRepairReview {
	raw := []byte(record + "\n")
	sum := sha256.Sum256(raw)
	return &system.NativeRepairReview{SHA256: hex.EncodeToString(sum[:]), Record: raw, ActivationAuthorityUnchanged: true}
}

func TestNativeRepairCommandsSeparateOriginalPreparationAndReview(t *testing.T) {
	prep := nativeRepairCommandReview(`{"stage":"preparation"}`)
	proposal := nativeRepairCommandReview(`{"stage":"execution"}`)
	origin := strings.Repeat("a", 64)
	for _, operation := range []string{"prepare", "review"} {
		t.Run(operation, func(t *testing.T) {
			calls := 0
			cmd := newNativeRepairCommand(nativeRepairOperations{
				prepare: func(_ context.Context, request system.NativeRepairRequest) (*system.NativeRepairReview, error) {
					calls++
					if operation != "prepare" || request != (system.NativeRepairRequest{Mode: "active", OriginUpdateSHA256: origin}) {
						t.Fatal("wrong original source selection", request)
					}
					return prep, nil
				},
				review: func(_ context.Context, digest string) (*system.NativeRepairReview, error) {
					calls++
					if operation != "review" || digest != prep.SHA256 {
						t.Fatal("wrong retained preparation")
					}
					return proposal, nil
				},
			})
			args := []string{"review", prep.SHA256}
			if operation == "prepare" {
				args = []string{"prepare", "--mode", "active", "--origin-update", origin}
			}
			var output bytes.Buffer
			cmd.SetArgs(args)
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			if err := cmd.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			if calls != 1 || !strings.Contains(output.String(), "No package transaction performed") || strings.Contains(output.String(), "completed") {
				t.Fatal("review implied native execution", output.String())
			}
			if operation == "review" && !strings.Contains(output.String(), "Existing activation authority is unchanged") {
				t.Fatal("review omitted authority boundary")
			}
		})
	}
}

func TestNativeRepairCommandsRejectOtherArchiveAndPolicySelectors(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"prepare"}, {"prepare", "--mode", "automatic", "--origin-update", digest}, {"prepare", "--mode", "inactive", "--origin-update", strings.Repeat("A", 64)},
		{"prepare", "--mode", "active", "--origin-update", digest, "--candidate-bundle", "/private/replacement"}, {"prepare", "--mode", "active", "--origin-update", digest, "--source-version", "v5.00.1"},
		{"review"}, {"review", digest, digest}, {"review", "/private/" + digest}, {"review", digest, "--config", "/private/alternative"}, {"apply", digest, "--candidate-bundle", "/private/other"},
	} {
		called := false
		cmd := newNativeRepairCommand(nativeRepairOperations{
			prepare: func(context.Context, system.NativeRepairRequest) (*system.NativeRepairReview, error) {
				called = true
				return nil, nil
			},
			review: func(context.Context, string) (*system.NativeRepairReview, error) { called = true; return nil, nil },
		})
		cmd.PersistentFlags().String("config", "", "fixture")
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.ExecuteContext(t.Context()); err == nil || called {
			t.Fatal("unsupported selector reached repair", args, err)
		}
	}
}

func TestNativeRepairCommandRequiresExactSeparateReview(t *testing.T) {
	prep := nativeRepairCommandReview(`{"stage":"preparation"}`)
	for _, state := range []string{"nil", "same-review", "changed-bytes", "changed-authority", "refused", "cancelled"} {
		t.Run(state, func(t *testing.T) {
			called := false
			refused := errors.New("origin refused")
			cmd := newNativeRepairCommand(nativeRepairOperations{review: func(context.Context, string) (*system.NativeRepairReview, error) {
				called = true
				proposal := nativeRepairCommandReview(`{"stage":"execution"}`)
				switch state {
				case "nil":
					return nil, nil
				case "same-review":
					return prep, nil
				case "changed-bytes":
					proposal.Record = []byte("{}\n")
				case "changed-authority":
					proposal.ActivationAuthorityUnchanged = false
				case "refused":
					return nil, refused
				}
				return proposal, nil
			}})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if state == "cancelled" {
				cancel()
			}
			cmd.SetArgs([]string{"review", prep.SHA256})
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			err := cmd.ExecuteContext(ctx)
			if err == nil || state == "cancelled" && called || state == "refused" && !errors.Is(err, refused) {
				t.Fatal("invalid review accepted", state, err)
			}
		})
	}
}

func TestNativeRepairRootPreRunPreservesReadOnlyGuards(t *testing.T) {
	withoutCompetingNativeRemovalDebt(t)
	oldRemoval := inspectRemovalTombstone
	oldRecovery, oldInit, oldWireGuard, oldEdit := recoverPendingFirewallTransactionHook, initConfigHook, preflightWireGuardPolicyTransition, refusePendingModuleEditHook
	t.Cleanup(func() {
		inspectRemovalTombstone = oldRemoval
		recoverPendingFirewallTransactionHook, initConfigHook, preflightWireGuardPolicyTransition, refusePendingModuleEditHook = oldRecovery, oldInit, oldWireGuard, oldEdit
	})
	mutations, guards, debtCalls := 0, 0, 0
	recoverPendingFirewallTransactionHook = func() error { mutations++; return nil }
	initConfigHook = func() { mutations++ }
	inspectRemovalTombstone = func() (bool, error) { guards++; return false, nil }
	preflightWireGuardPolicyTransition = func() error { return nil }
	refusePendingModuleEditHook = func() error { return nil }
	verifyNativeUpdateDebtHook = func(context.Context) error { debtCalls++; return nil }
	for _, operation := range []string{"prepare", "review", "apply", "recover"} {
		command, _, err := rootCmd.Find([]string{"repair", "native", operation})
		if err != nil || command.Parent() != nativeRepairCmd {
			t.Fatal("repair command not registered at actual root", err)
		}
		if err := rootCmd.PersistentPreRunE(command, nil); err != nil {
			t.Fatal(err)
		}
		if commandAllowedDuringRemoval(command) {
			t.Fatal("repair bypasses removal refusal")
		}
	}
	if mutations != 0 || guards != 4 || debtCalls != 3 {
		t.Fatal("repair root prepared host or lost guards", mutations, guards, debtCalls)
	}
	command, _, _ := rootCmd.Find([]string{"repair", "native", "review"})
	inspectRemovalTombstone = func() (bool, error) { return true, nil }
	if err := rootCmd.PersistentPreRunE(command, nil); err == nil {
		t.Fatal("repair bypassed pending removal")
	}
	recovery, _, _ := rootCmd.Find([]string{"repair", "native", "recover"})
	if err := rootCmd.PersistentPreRunE(recovery, nil); err == nil {
		t.Fatal("repair recovery bypassed pending removal")
	}
	refused := errors.New("unresolved native debt")
	verifyNativeUpdateDebtHook = func(context.Context) error { return refused }
	if err := rootCmd.PersistentPreRunE(command, nil); !errors.Is(err, refused) {
		t.Fatal("repair bypassed ordinary native debt", err)
	}
	if mutations != 0 {
		t.Fatal("refused repair changed host")
	}
}

func TestNativeRepairApplyRequiresExactPreservedAuthorityResult(t *testing.T) {
	digest := strings.Repeat("b", 64)
	for _, state := range []string{"exact", "nil", "foreign-execution", "changed-authority", "refused", "cancelled"} {
		t.Run(state, func(t *testing.T) {
			calls := 0
			refused := errors.New("native repair refused")
			cmd := newNativeRepairCommand(nativeRepairOperations{apply: func(_ context.Context, requested string) (*system.NativeRepairResult, error) {
				calls++
				if requested != digest {
					t.Fatal("wrong execution approval")
				}
				result := &system.NativeRepairResult{ExecutionSHA256: digest, ActivationAuthorityUnchanged: true}
				switch state {
				case "nil":
					return nil, nil
				case "foreign-execution":
					result.ExecutionSHA256 = strings.Repeat("f", 64)
				case "changed-authority":
					result.ActivationAuthorityUnchanged = false
				case "refused":
					return nil, refused
				}
				return result, nil
			}})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if state == "cancelled" {
				cancel()
			}
			var output bytes.Buffer
			cmd.SetArgs([]string{"apply", digest})
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			err := cmd.ExecuteContext(ctx)
			if (err == nil) != (state == "exact") || state == "cancelled" && calls != 0 || state == "refused" && !errors.Is(err, refused) {
				t.Fatal("invalid repair result admitted", state, err)
			}
			if strings.Contains(output.String(), "was reinstalled") != (state == "exact") {
				t.Fatal("false native repair success", output.String())
			}
		})
	}
}

func TestNativeRepairRecoveryUsesSeparateReviewAndActualRegisteredRoute(t *testing.T) {
	digest := strings.Repeat("b", 64)
	review := nativeRepairCommandReview(`{"stage":"no-replay-recovery"}`)
	for _, approve := range []bool{false, true} {
		calls := 0
		cmd := newNativeRepairCommand(nativeRepairOperations{recover: func(_ context.Context, execution, approval string) (*system.NativeRepairReview, error) {
			calls++
			if execution != digest || approve && approval != review.SHA256 || !approve && approval != "" {
				t.Fatal("wrong separate recovery authority")
			}
			return review, nil
		}})
		args := []string{"recover", digest}
		if approve {
			args = append(args, "--approve", review.SHA256)
		}
		var output bytes.Buffer
		cmd.SetArgs(args)
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if calls != 1 || !approve && !strings.Contains(output.String(), "No recovery performed") || approve && !strings.Contains(output.String(), "No package transaction was replayed") {
			t.Fatal("recovery claim differs", output.String())
		}
	}
	withoutCompetingNativeRemovalDebt(t)
	refusal := errors.New("other mutation must observe debt")
	verifyNativeUpdateDebtHook = func(context.Context) error { return refusal }
	command, _, err := rootCmd.Find([]string{"repair", "native", "recover"})
	if err != nil || command != registeredNativeRepairRecoveryCmd || command.Parent() != nativeRepairCmd {
		t.Fatal("recovery route is not the fixed registered handler", err)
	}
	if err := enforceNativeUpdateDebt(command); err != nil {
		t.Fatal("fixed controller cannot inspect its exact debt", err)
	}
	lookalike := newNativeRepairCommand(nativeRepairOperations{})
	fake, _, err := lookalike.Find([]string{"recover"})
	if err != nil {
		t.Fatal(err)
	}
	if err := enforceNativeUpdateDebt(fake); !errors.Is(err, refusal) {
		t.Fatal("unregistered recovery acquired debt exception", err)
	}
	apkDebt := errors.New("pending APK removal")
	verifyAPKRemovalDebtHook = func(context.Context) error { return apkDebt }
	if err := enforceNativeUpdateDebt(command); !errors.Is(err, apkDebt) {
		t.Fatal("registered Debian repair recovery ignored competing APK removal", err)
	}
}
