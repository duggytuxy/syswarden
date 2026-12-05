//go:build linux

package cmd

import (
	"context"
	"errors"
	"fmt"

	"syswarden-cli/pkg/cronstate"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

var prepareCronRecovery = system.PrepareCronRecovery

var configCronRecoveryCmd = &cobra.Command{
	Use:   "recover-cron",
	Short: "Review and recover an interrupted owned scheduling transaction",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) (result error) {
		if err := readonlyConfigurationLifecyclePreflight(cmd); err != nil {
			return err
		}
		plan, err := prepareCronRecovery(cmd.Context())
		if err != nil {
			return fmt.Errorf("inspect interrupted scheduling without changes: %w", err)
		}
		defer func() { result = errors.Join(result, plan.Close()) }()
		return reviewCronRecovery(cmd, plan)
	},
}

type reviewedCronRecovery interface {
	Review() cronstate.RecoveryReview
	Apply(context.Context, string, func() error) error
}

func reviewCronRecovery(cmd *cobra.Command, plan reviewedCronRecovery) error {
	review := plan.Review()
	requested, err := cmd.Flags().GetString("approve-plan")
	if err != nil {
		return err
	}
	if !review.Pending {
		if requested != "" {
			return errors.New("the reviewed pending cron transaction no longer exists")
		}
		fmt.Fprintln(cmd.OutOrStdout(), "No interrupted owned scheduling transaction requires recovery.")
		return nil
	}
	output := cmd.OutOrStdout()
	switch review.Action {
	case "restore_original_schedule":
		fmt.Fprintln(output, "Recovery restores the recorded original owned schedule, including its original absence.")
	case "finish_committed_cleanup":
		fmt.Fprintln(output, "Recovery keeps the committed owned schedule and finishes its recorded cleanup.")
	case "discard_unpublished_candidate":
		fmt.Fprintln(output, "Recovery discards only the recorded unpublished scheduling candidate.")
	default:
		return errors.New("unsupported cron recovery action")
	}
	fmt.Fprintln(output, "The administrator root crontab and unrelated jobs remain unchanged. This does not select a list, activate policy or restart services.")
	fmt.Fprintf(output, "Cron recovery plan SHA256: %s\n", review.SHA256)
	if requested == "" {
		return fmt.Errorf("no recovery applied; review this plan, then repeat %q with --approve-plan %s", cmd.CommandPath(), review.SHA256)
	}
	if requested != review.SHA256 {
		return errors.New("cron recovery approval does not match the current retained transaction; no recovery applied")
	}
	if err := plan.Apply(cmd.Context(), requested, func() error { return readonlyConfigurationLifecyclePreflight(cmd) }); err != nil {
		return fmt.Errorf("cron recovery refused; preserve retained transaction evidence: %w", err)
	}
	fmt.Fprintln(output, "Recorded scheduling recovery completed. Review TOML and obtain any required activation approval before reload.")
	return nil
}

func init() {
	configCronRecoveryCmd.Flags().String("approve-plan", "", "Approve the exact current cron recovery plan SHA256")
	configCmd.AddCommand(configCronRecoveryCmd)
}
