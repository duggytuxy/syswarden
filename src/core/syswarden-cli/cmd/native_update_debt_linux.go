//go:build linux

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"

	"syswarden-cli/config"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

var verifyNativeUpdateDebtHook = config.VerifyNativeUpdateDebt
var verifyAPKRemovalDebtHook = config.VerifyAPKRemovalDebt
var verifyAPKRecoveryOtherNativeDebtHook = config.VerifyAPKRecoveryOtherNativeDebt
var verifyAPKPreparationRecoveryOtherDebtHook = config.VerifyAPKPreparationRecoveryOtherDebt

var registeredAPKPackagePreparation *cobra.Command

type installedAPKRetentionContext struct{}

func installedAPKRetentionRetry(cmd *cobra.Command, executable string) bool {
	if cmd == nil || executable != "/opt/syswarden/bin/syswarden-cli" {
		return false
	}
	if apkOperatorRetentionCommand(cmd) {
		return true
	}
	return cmd == registeredAPKPackagePreparation && cmd.Flags().NFlag() == 0
}

// Incomplete native replacement must not be hidden by a different operation
// changing configuration, packages, services or protection. Only the exact
// independent recovery entry point may consume that debt. Inspection remains
// available and never grants mutation authority.
func enforceNativeUpdateDebt(cmd *cobra.Command) error {
	if staticInformationCommand(cmd) || configurationInspectionCommand(cmd) || readOnlySSHPolicyCommand(cmd) || cmd == configValidateCmd || cmd == configGetCmd {
		return nil
	}
	if cmd != nil && (cmd == registeredAPKRemovalInspectionCmd || cmd == registeredAPKPreparationInspection) {
		return nil
	}
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	if cmd != nil && cmd == registeredAPKHookDirectoryRelease {
		return verifyAPKRecoveryOtherNativeDebtHook(ctx)
	}
	if cmd != nil && cmd == registeredAPKPreparationRecovery {
		return verifyAPKPreparationRecoveryOtherDebtHook(ctx)
	}
	if err := verifyAPKRemovalDebtHook(ctx); err != nil {
		return err
	}
	if cmd != nil && cmd == registeredNativeRepairRecoveryCmd {
		// The fixed repair controller checks every other native debt and authenticates
		// this one target before any separately approved recovery effect.
		return nil
	}
	if nativeUpdateCmd != nil && cmd != nil && cmd.Parent() == nativeUpdateCmd && cmd.Name() == "recover" {
		return nil
	}
	if cmd != nil && (cmd == registeredActiveAPKRecoveryCmd || cmd == registeredInactiveAPKRecoveryCmd) {
		if err := verifyAPKRecoveryOtherNativeDebtHook(ctx); err != nil {
			return fmt.Errorf("other native update recovery must finish before APK recovery: %w", err)
		}
		return nil
	}
	if err := verifyNativeUpdateDebtHook(ctx); err != nil {
		if errors.Is(err, config.ErrAPKUnknownTerminalEvidence) {
			executable, exeErr := os.Readlink("/proc/self/exe")
			if exeErr == nil && installedAPKRetentionRetry(cmd, executable) {
				if proofErr := system.VerifyInstalledAPKRetirementForPreparation(ctx); proofErr != nil {
					return proofErr
				}
				if apkOperatorRetentionCommand(cmd) {
					cmd.SetContext(context.WithValue(ctx, installedAPKRetentionContext{}, true))
				}
				return nil
			}
		}
		return fmt.Errorf("native update recovery must finish before another mutation: %w", err)
	}
	return nil
}
