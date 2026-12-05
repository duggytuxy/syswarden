//go:build linux

package cmd

import (
	"context"
	"errors"
	"testing"
)

func TestFreshAPKConfigurationCommandKeepsOrdinaryGatesAndFixedAction(t *testing.T) {
	for _, refusal := range []string{"", "debt", "removal", "wireguard", "firewall", "edit", "custody", "configuration"} {
		t.Run(refusal, func(t *testing.T) {
			t.Setenv("SYSWARDEN_PKG_INSTALL", "1")
			t.Setenv("SYSWARDEN_NATIVE_INSTALL_PHASE", "fresh")
			t.Setenv("SYSWARDEN_OFFLINE_QUALIFICATION", "")
			oldDebt, oldRemoval := verifyNativeUpdateDebtHook, inspectRemovalTombstone
			oldWireGuard, oldFirewall, oldEdit := preflightWireGuardPolicyTransition, refusePendingFirewallTransactionHook, refusePendingModuleEditHook
			oldCustody, oldConfiguration := stageFreshPackageConfiguration, stageFreshNativeConfiguration
			t.Cleanup(func() {
				verifyNativeUpdateDebtHook, inspectRemovalTombstone = oldDebt, oldRemoval
				preflightWireGuardPolicyTransition, refusePendingFirewallTransactionHook, refusePendingModuleEditHook = oldWireGuard, oldFirewall, oldEdit
				stageFreshPackageConfiguration, stageFreshNativeConfiguration = oldCustody, oldConfiguration
			})
			want := errors.New("retained recovery state")
			gate := func(name string) error {
				if refusal == name {
					return want
				}
				return nil
			}
			verifyNativeUpdateDebtHook = func(context.Context) error { return gate("debt") }
			inspectRemovalTombstone = func() (bool, error) { return false, gate("removal") }
			preflightWireGuardPolicyTransition = func() error { return gate("wireguard") }
			refusePendingFirewallTransactionHook = func() error { return gate("firewall") }
			refusePendingModuleEditHook = func() error { return gate("edit") }
			underCustody, calls := false, 0
			stageFreshPackageConfiguration = func(_ context.Context, configure func() error) error {
				if err := gate("custody"); err != nil {
					return err
				}
				underCustody = true
				defer func() { underCustody = false }()
				return configure()
			}
			stageFreshNativeConfiguration = func(path string) error {
				if !underCustody || path != "/etc/syswarden/config" {
					t.Fatal("configuration escaped fixed custody action")
				}
				calls++
				return gate("configuration")
			}
			err := stageFreshAPKConfigurationCommand(internalAPKLaunchersCmd)
			if (err == nil) != (refusal == "") || err != nil && !errors.Is(err, want) {
				t.Fatal("incorrect fixed staging result", err)
			}
			if (calls == 1) != (refusal == "" || refusal == "configuration") {
				t.Fatal("configuration ran before admission", calls)
			}
			// The same inherited fresh environment never exempts ordinary install.
			verifyNativeUpdateDebtHook = func(context.Context) error { return want }
			if err := rootCmd.PersistentPreRunE(installCmd, nil); !errors.Is(err, want) {
				t.Fatal("fresh environment bypassed ordinary debt", err)
			}
		})
	}
}

func TestFreshAPKConfigurationCommandRefusesWrongNativePhase(t *testing.T) {
	old := stageFreshPackageConfiguration
	t.Cleanup(func() { stageFreshPackageConfiguration = old })
	stageFreshPackageConfiguration = func(context.Context, func() error) error { t.Fatal("wrong phase entered fresh custody"); return nil }
	for _, phase := range []string{"", "upgrade", "unknown"} {
		t.Setenv("SYSWARDEN_PKG_INSTALL", "1")
		t.Setenv("SYSWARDEN_NATIVE_INSTALL_PHASE", phase)
		if err := stageFreshAPKConfigurationCommand(internalAPKLaunchersCmd); err == nil {
			t.Fatal("accepted non-fresh native phase", phase)
		}
	}
	t.Setenv("SYSWARDEN_NATIVE_INSTALL_PHASE", "fresh")
	t.Setenv("SYSWARDEN_OFFLINE_QUALIFICATION", "1")
	if err := stageFreshAPKConfigurationCommand(internalAPKLaunchersCmd); err == nil {
		t.Fatal("offline intent-only scope entered configuration callback")
	}
}
