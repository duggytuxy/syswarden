//go:build linux

package cmd

import (
	"errors"
	"fmt"
	"os"

	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

var stageFreshPackageLaunchers = system.StageFreshAPKLaunchers

var completeFreshPackageLaunchers = system.CompleteFreshAPKLaunchers

var stageFreshPackageConfiguration = system.StageFreshAPKConfiguration

// This exact command bypasses the normal policy loader and firewall recovery.
// Its flag selects a fixed intent consumer, never permission to adopt aliases.
var internalAPKLaunchersCmd = &cobra.Command{
	Use:    "internal-apk-launchers",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if os.Geteuid() != 0 {
			return errors.New("APK launcher completion requires root")
		}
		complete, completeErr := cmd.Flags().GetBool("complete-fresh")
		stage, stageErr := cmd.Flags().GetBool("stage-fresh")
		configuration, configurationErr := cmd.Flags().GetBool("stage-fresh-configuration")
		selected := 0
		for _, enabled := range []bool{complete, stage, configuration} {
			if enabled {
				selected++
			}
		}
		if completeErr != nil || stageErr != nil || configurationErr != nil || selected != 1 ||
			cmd.Flags().Changed("complete-fresh") != complete || cmd.Flags().Changed("stage-fresh") != stage ||
			cmd.Flags().Changed("stage-fresh-configuration") != configuration {
			return errors.New("APK launcher ingress requires exactly one explicit fresh operation")
		}
		if err := enforceRemovalState(cmd); err != nil {
			return err
		}
		if configuration {
			return stageFreshAPKConfigurationCommand(cmd)
		}
		if stage {
			return stageFreshPackageLaunchers(cmd.Context())
		}
		return completeFreshPackageLaunchers(cmd.Context())
	},
}

// This fixed action never enters install, activation, service preparation or
// firewall recovery. Environment phase flags alone grant no write authority.
func stageFreshAPKConfigurationCommand(cmd *cobra.Command) error {
	if !freshNativePackageInstallation() || system.OfflineQualificationPackageInstall() {
		return errors.New("APK configuration staging requires the normal fresh native hook phase")
	}
	if err := enforceNativeUpdateDebt(cmd); err != nil {
		return err
	}
	preflight := func() error {
		if err := enforceRemovalState(cmd); err != nil {
			return err
		}
		if err := preflightWireGuardPolicyTransition(); err != nil {
			return err
		}
		if err := refusePendingFirewallTransactionHook(); err != nil {
			return err
		}
		return refusePendingModuleEditHook()
	}
	if err := preflight(); err != nil {
		return err
	}
	if err := stageFreshPackageConfiguration(cmd.Context(), func() error {
		if err := preflight(); err != nil {
			return err
		}
		return stageFreshNativeConfiguration("/etc/syswarden/config")
	}); err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), "[INFO] Package installed without activating lists, modules, hardening, services or firewall rules. Configure TOML with 'syswarden config', run 'syswarden config validate', then use 'syswarden config activate' to review and explicitly approve the selected effects.")
	return nil
}

func init() {
	internalAPKLaunchersCmd.Flags().Bool("complete-fresh", false, "complete only the exact pending fresh APK launcher intent after native commit")
	internalAPKLaunchersCmd.Flags().Bool("stage-fresh", false, "stage exact fresh APK launcher intent before native commit without creating aliases")
	internalAPKLaunchersCmd.Flags().Bool("stage-fresh-configuration", false, "stage validated configuration only while newly published fresh APK intent remains under exact custody")
	rootCmd.AddCommand(internalAPKLaunchersCmd)
}
