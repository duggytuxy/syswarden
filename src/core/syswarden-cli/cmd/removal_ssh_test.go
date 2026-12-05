package cmd

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestRemovalSSHReadinessAndRetirementPrecedeFirewallEffects(t *testing.T) {
	oldPreflight, oldRetire := preflightSSHPolicyForRemoval, retireSSHPolicyEvidenceForRemoval
	oldBegin, oldPrepare := beginRemoval, prepareFirewallStateForRemoval
	oldCleanup, oldUninstall := cleanupFirewallStateForRemoval, uninstallHostSystem
	t.Cleanup(func() {
		preflightSSHPolicyForRemoval, retireSSHPolicyEvidenceForRemoval = oldPreflight, oldRetire
		beginRemoval, prepareFirewallStateForRemoval = oldBegin, oldPrepare
		cleanupFirewallStateForRemoval, uninstallHostSystem = oldCleanup, oldUninstall
	})
	for _, entry := range []string{"standalone", "native-package-preparation"} {
		for _, refusal := range []string{"readiness", "relocation", "service"} {
			t.Run(entry+"/"+refusal, func(t *testing.T) {
				var calls []string
				sentinel := errors.New("synthetic SSH lifecycle boundary")
				stage := func(name string) func() error {
					return func() error {
						calls = append(calls, name)
						if name == refusal {
							return sentinel
						}
						return nil
					}
				}
				preflightSSHPolicyForRemoval = stage("readiness")
				beginRemoval = stage("barrier")
				retireSSHPolicyEvidenceForRemoval = stage("relocation")
				prepareFirewallStateForRemoval = stage("service")
				cleanupFirewallStateForRemoval = func(context.Context) error { t.Fatal("SSH boundary reached firewall cleanup"); return nil }
				uninstallHostSystem = func() error { t.Fatal("SSH boundary reached final product removal"); return nil }
				var err error
				if entry == "standalone" {
					err = uninstallCmd.RunE(uninstallCmd, nil)
				} else {
					err = preparePackageRemovalCmd.RunE(preparePackageRemovalCmd, nil)
				}
				if !errors.Is(err, sentinel) {
					t.Fatal("SSH refusal lost", err)
				}
				expected := []string{"readiness"}
				if refusal != "readiness" {
					expected = append(expected, "barrier", "relocation")
				}
				if refusal == "service" {
					expected = append(expected, "service")
				}
				if !reflect.DeepEqual(calls, expected) {
					t.Fatal("incorrect lifecycle order", calls, expected)
				}
			})
		}
	}
}

// ExecuteC includes root preparation as well as RunE. A RunE-only regression
// would miss automatic configuration or firewall effects before SSH inspection.
func TestRemovalSSHRefusalPrecedesPublicCommandPreparation(t *testing.T) {
	oldPreflight, oldAPK, oldUninstall := preflightSSHPolicyForRemoval, preflightAPKLaunchersForRemoval, preflightUninstall
	oldModule, oldWG, oldDebt := refusePendingModuleEditHook, preflightWireGuardPolicyTransition, verifyNativeUpdateDebtHook
	oldRecover, oldLoad, oldRetain := recoverPendingFirewallTransactionHook, initConfigHook, retainAPKPayload
	oldErrors, oldUsage := rootCmd.SilenceErrors, rootCmd.SilenceUsage
	t.Cleanup(func() {
		preflightSSHPolicyForRemoval, preflightAPKLaunchersForRemoval, preflightUninstall = oldPreflight, oldAPK, oldUninstall
		refusePendingModuleEditHook, preflightWireGuardPolicyTransition, verifyNativeUpdateDebtHook = oldModule, oldWG, oldDebt
		recoverPendingFirewallTransactionHook, initConfigHook, retainAPKPayload = oldRecover, oldLoad, oldRetain
		rootCmd.SilenceErrors, rootCmd.SilenceUsage = oldErrors, oldUsage
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	t.Setenv("SYSWARDEN_PKG_INSTALL", "")
	t.Setenv("SYSWARDEN_OFFLINE_QUALIFICATION", "")
	refusePendingModuleEditHook = func() error { return nil }
	preflightWireGuardPolicyTransition = func() error { return nil }
	verifyNativeUpdateDebtHook = func(context.Context) error { return nil }
	preflightAPKLaunchersForRemoval = func() error { return nil }
	preflightUninstall = func() error { t.Fatal("SSH refusal reached uninstall preparation"); return nil }
	recoverPendingFirewallTransactionHook = func() error { t.Fatal("SSH refusal reached firewall recovery"); return nil }
	initConfigHook = func() { t.Fatal("SSH refusal reached automatic configuration loading") }
	retainAPKPayload = false
	rootCmd.SilenceErrors, rootCmd.SilenceUsage = true, true
	failure := errors.New("synthetic pending SSH restoration")
	for _, command := range []string{"uninstall", "prepare-package-removal"} {
		t.Run(command, func(t *testing.T) {
			calls := 0
			preflightSSHPolicyForRemoval = func() error { calls++; return failure }
			var output bytes.Buffer
			rootCmd.SetOut(&output)
			rootCmd.SetErr(&output)
			rootCmd.SetArgs([]string{command})
			_, err := rootCmd.ExecuteC()
			if !errors.Is(err, failure) || calls != 1 {
				t.Fatalf("public command lost its early SSH refusal: calls=%d error=%v output=%q", calls, err, output.String())
			}
		})
	}
}
