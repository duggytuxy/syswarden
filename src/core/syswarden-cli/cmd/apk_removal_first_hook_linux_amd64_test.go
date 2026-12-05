//go:build linux && amd64

package cmd

import (
	"context"
	"errors"
	"testing"

	"github.com/spf13/cobra"
)

func TestAPKRemovalFirstHookFixedArguments(t *testing.T) {
	gate := "etc/apk/commit_hooks.d/00-syswarden-removal-v1"
	calls := 0
	refusal := errors.New("original live binding is absent")
	command := newAPKRemovalFirstHookCommand(func(_ context.Context, actualGate, phase string) error {
		calls++
		if actualGate != gate || phase != "pre-commit" {
			t.Fatal("unbound arguments reached the handler")
		}
		return refusal
	})
	command.SetContext(context.Background())
	for _, args := range [][]string{nil, {gate}, {gate, "pre-commit", "extra"}, {gate, "post-commit"}, {"/" + gate, "pre-commit"}, {"./" + gate, "pre-commit"}, {"etc/apk/commit_hooks.d/../commit_hooks.d/00-syswarden-removal-v1", "pre-commit"}, {"/tmp/00-syswarden-removal-v1", "pre-commit"}, {"/etc/apk/commit_hooks.d/../commit_hooks.d/00-syswarden-removal-v1", "pre-commit"}} {
		if err := command.Args(command, args); err == nil {
			t.Fatal("invalid first-hook arguments accepted", args)
		}
		if err := command.RunE(command, args); err == nil || calls != 0 {
			t.Fatal("invalid arguments reached live handling", args, err)
		}
	}
	args := []string{gate, "pre-commit"}
	if err := command.Args(command, args); err != nil {
		t.Fatal(err)
	}
	if err := command.RunE(command, args); !errors.Is(err, refusal) || calls != 1 {
		t.Fatal("valid grammar changed the original handler refusal", err)
	}
	command.Flags().String("config", "", "test-only configuration override")
	if err := command.Flags().Set("config", "/tmp/foreign.toml"); err != nil {
		t.Fatal(err)
	}
	if err := command.RunE(command, args); err == nil || calls != 1 {
		t.Fatal("configuration override reached live handling", err)
	}
}

func TestAPKRemovalFirstHookCancellationAndRegistration(t *testing.T) {
	calls := 0
	command := newAPKRemovalFirstHookCommand(func(context.Context, string, string) error { calls++; return nil })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	command.SetContext(ctx)
	args := []string{"etc/apk/commit_hooks.d/00-syswarden-removal-v1", "pre-commit"}
	if err := command.RunE(command, args); !errors.Is(err, context.Canceled) || calls != 0 {
		t.Fatal("cancelled first hook reached live handling", err)
	}
	found, _, err := rootCmd.Find([]string{"internal-apk-removal-first-hook"})
	if err != nil || found != internalAPKRemovalFirstHookCmd || !found.Hidden {
		t.Fatal("fixed private first-hook command is not registered", err)
	}
	if err := internalAPKRemovalRoleCmd.Args(internalAPKRemovalRoleCmd, []string{"native", "pre-commit"}); err == nil {
		t.Fatal("existing bootstrap role parser accepted the helper argument shape")
	}
}

func TestAPKRemovalFirstHookBypassAuthenticatesBeforeHostPreparation(t *testing.T) {
	oldRemovalDebt := verifyAPKRemovalDebtHook
	oldDebt, oldLoad, oldRecover := verifyNativeUpdateDebtHook, initConfigHook, recoverPendingFirewallTransactionHook
	defer func() {
		verifyAPKRemovalDebtHook = oldRemovalDebt
		verifyNativeUpdateDebtHook, initConfigHook, recoverPendingFirewallTransactionHook = oldDebt, oldLoad, oldRecover
	}()
	debtCalls := 0
	debt := errors.New("ordinary startup must refuse pending native debt")
	verifyAPKRemovalDebtHook = func(context.Context) error { return nil }
	verifyNativeUpdateDebtHook = func(context.Context) error { debtCalls++; return debt }
	initConfigHook = func() { t.Fatal("private first hook loaded ordinary configuration") }
	recoverPendingFirewallTransactionHook = func() error { t.Fatal("private first hook changed firewall state"); return nil }
	args := []string{"etc/apk/commit_hooks.d/00-syswarden-removal-v1", "pre-commit"}
	if err := rootCmd.PersistentPreRunE(internalAPKRemovalFirstHookCmd, args); err != nil || debtCalls != 0 {
		t.Fatal("registered first hook did not reach its own live authentication", err, debtCalls)
	}
	copy := &cobra.Command{Use: internalAPKRemovalFirstHookCmd.Use, Hidden: true}
	copy.SetContext(context.Background())
	if err := rootCmd.PersistentPreRunE(copy, args); !errors.Is(err, debt) || debtCalls != 1 {
		t.Fatal("a named copy bypassed ordinary startup debt", err, debtCalls)
	}
}
