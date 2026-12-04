package cmd

import (
	"encoding/json"
	"fmt"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type apkOperatorRetentionContext struct{}

var registeredOperatorRetention *cobra.Command

func init() { registeredOperatorRetention = recoverRemovalCmd }

func apkOperatorRetentionCommand(cmd *cobra.Command) bool {
	if cmd == nil || cmd != registeredOperatorRetention {
		return false
	}
	flags := cmd.Flags()
	retain, err := flags.GetBool("retain-operator-config")
	if err != nil || !retain || !flags.Changed("retain-operator-config") {
		return false
	}
	apply, err := flags.GetBool("apply")
	digest, digestErr := flags.GetString("plan-sha256")
	exact := err == nil && digestErr == nil && (!apply && digest == "" || apply && inactiveAPKDigest(digest))
	flags.Visit(func(flag *pflag.Flag) {
		if flag.Name != "retain-operator-config" && (!apply || flag.Name != "apply" && flag.Name != "plan-sha256") {
			exact = false
		}
	})
	return exact
}

func runOperatorConfigurationRetention(cmd *cobra.Command, apply bool, digest string) error {
	var plan system.OperatorConfigurationRetentionPlan
	var decision string
	var err error
	postErase := cmd.Context() != nil && cmd.Context().Value(apkOperatorRetentionContext{}) == true
	if postErase {
		if !apkOperatorRetentionCommand(cmd) {
			return fmt.Errorf("the APK recovery selection changed after admission")
		}
		plan, decision, err = system.RetainErasedAPKOperatorConfiguration(cmd.Context(), apply, digest)
	} else if cmd.Context() != nil && cmd.Context().Value(installedAPKRetentionContext{}) == true {
		if !apkOperatorRetentionCommand(cmd) {
			return fmt.Errorf("the installed APK retention selection changed after admission")
		}
		plan, decision, err = system.RetainInstalledAPKOperatorConfiguration(cmd.Context(), apply, digest)
	} else if apply {
		plan, decision, err = applyOperatorConfigurationRetention(digest)
	} else {
		plan, err = inspectOperatorConfigurationRetention()
	}
	if err != nil {
		return err
	}
	return writeOperatorConfigurationRetention(cmd, plan, decision, apply, postErase)
}

func writeOperatorConfigurationRetention(cmd *cobra.Command, plan system.OperatorConfigurationRetentionPlan, decision string, apply, postErase bool) error {
	wire, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	actual, err := system.OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\n\nPlan SHA-256: %s\n", wire, actual); err != nil {
		return err
	}
	switch {
	case plan.RetainedFreshTemplate != nil && apply:
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "The reviewed administrator files and the original empty SysWarden user template are preserved at their existing paths. Private template retention decision: %s\n", decision)
	case plan.RetainedFreshTemplate != nil:
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Review the administrator files and the separately identified original empty SysWarden template. This decision preserves them at their current paths. Its template evidence binds both the original file and its migration master. To approve this exact retention, run sudo syswarden recover-removal --retain-operator-config --apply --plan-sha256 %s\n", actual)
	case apply && postErase:
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Administrator configuration remains at its original paths. Private retention decision: %s\n", decision)
	case apply:
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Administrator configuration remains unchanged at its original paths. Private retention decision: %s\nResume the original uninstall, remove or purge command. Later administrator edits remain protected; new unreviewed paths require a separate decision.\n", decision)
	default:
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Dry run only. Confirm that every listed file is administrator-owned configuration to preserve at its original path. This decision grants no deletion authority and publishes no file content. Apply this exact inventory with: sudo syswarden recover-removal --retain-operator-config --apply --plan-sha256 %s\n", actual)
	}
	if err == nil && apply && postErase {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "The APK registration was already absent. Remaining product artifacts require separate recovery.")
	}
	return err
}
