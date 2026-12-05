package cmd

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestAPKRetentionCommandDoesNotLoadConfigurationOrRecoverFirewall(t *testing.T) {
	oldObserve := observeAPKRecoveryPayload
	oldDebt := verifyNativeUpdateDebtHook
	observeAPKRecoveryPayload = func(context.Context) (string, bool, error) { return "", false, nil }
	verifyNativeUpdateDebtHook = func(context.Context) error { return nil }
	defer func() { observeAPKRecoveryPayload = oldObserve; verifyNativeUpdateDebtHook = oldDebt }()
	oldRetain, oldPreserve, oldLoad, oldRecover := retainAPKPayload, preserveAPKRemovalPayload, initConfigHook, recoverPendingFirewallTransactionHook
	defer func() {
		retainAPKPayload, preserveAPKRemovalPayload, initConfigHook, recoverPendingFirewallTransactionHook = oldRetain, oldPreserve, oldLoad, oldRecover
		preparePackageRemovalCmd.SetOut(nil)
	}()
	retainAPKPayload = true
	initConfigHook = func() { t.Fatal("APK recovery loaded configuration") }
	recoverPendingFirewallTransactionHook = func() error { t.Fatal("APK recovery changed firewall"); return nil }
	preparePackageRemovalCmd.SetOut(&bytes.Buffer{})
	for _, fail := range []bool{false, true} {
		called := false
		preserveAPKRemovalPayload = func() (string, error) {
			called = true
			if fail {
				return "", errors.New("backup refused")
			}
			return "/private/verified", nil
		}
		if err := rootCmd.PersistentPreRunE(preparePackageRemovalCmd, nil); err != nil {
			t.Fatal(err)
		}
		err := preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil)
		if !called || (err != nil) != fail {
			t.Fatal("retention outcome was not propagated", err)
		}
	}
}

func TestAPKRecoveryFixedCommandAuthenticatesBeforeOrdinaryRetention(t *testing.T) {
	oldRetain, oldPreserve, oldObserve, oldDebt := retainAPKPayload, preserveAPKRemovalPayload, observeAPKRecoveryPayload, verifyNativeUpdateDebtHook
	oldLoad, oldRecover := initConfigHook, recoverPendingFirewallTransactionHook
	defer func() {
		retainAPKPayload, preserveAPKRemovalPayload, observeAPKRecoveryPayload, verifyNativeUpdateDebtHook = oldRetain, oldPreserve, oldObserve, oldDebt
		initConfigHook, recoverPendingFirewallTransactionHook = oldLoad, oldRecover
		preparePackageRemovalCmd.SetOut(nil)
	}()
	retainAPKPayload = true
	initConfigHook = func() { t.Fatal("recovery retention loaded policy") }
	recoverPendingFirewallTransactionHook = func() error { t.Fatal("recovery retention mutated firewall"); return nil }
	for _, kind := range []string{"coordinated", "ordinary", "ordinary-debt", "invalid-coordinator"} {
		t.Run(kind, func(t *testing.T) {
			var observed, debt, copied int
			observeAPKRecoveryPayload = func(context.Context) (string, bool, error) {
				observed++
				if kind == "invalid-coordinator" {
					return "", false, errors.New("coordinator unavailable")
				}
				return "/private/retained-original", kind == "coordinated", nil
			}
			verifyNativeUpdateDebtHook = func(context.Context) error {
				debt++
				if kind != "ordinary" {
					return errors.New("APK gate retirement remains pending")
				}
				return nil
			}
			preserveAPKRemovalPayload = func() (string, error) { copied++; return "/private/independent-backup", nil }
			var output bytes.Buffer
			preparePackageRemovalCmd.SetOut(&output)
			if err := rootCmd.PersistentPreRunE(preparePackageRemovalCmd, nil); err != nil {
				t.Fatal("fixed operation never reached its authenticated handler", err)
			}
			err := preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil)
			good := kind == "coordinated" || kind == "ordinary"
			if (err == nil) != good || observed != 1 {
				t.Fatal("wrong fixed observation outcome", kind, err, observed)
			}
			expectedDebt, expectedCopy := 0, 0
			if kind == "ordinary" || kind == "ordinary-debt" {
				expectedDebt = 1
			}
			if kind == "ordinary" {
				expectedCopy = 1
			}
			if debt != expectedDebt || copied != expectedCopy {
				t.Fatal("unexpected debt or independent copy effect", kind, debt, copied)
			}
			if !good && output.Len() != 0 {
				t.Fatal("failed retention reported success")
			}
		})
	}
}
