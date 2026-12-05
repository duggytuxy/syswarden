//go:build linux

package cmd

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/spf13/cobra"
	"syswarden-cli/config"
	"syswarden-cli/pkg/sshpolicy"
)

func newSSHRecoveryBootCommand(review func(context.Context, string, string, string) (sshpolicy.RecoveryBootSummary, error)) *cobra.Command {
	var plan, witness, approval string
	command := &cobra.Command{
		Use:   "recover-boot-target",
		Short: "Witness an interrupted V3 SSH inverse or review its target after reboot",
		Long:  "Before reboot, review the original live SSH target and approve the witness. After reboot, supply its digest to review the current target. Each step requires its own independent approval to seal one private record. Apply the resulting recovery digest separately to resume restoration.",
		Args:  cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("config"); flag != nil && flag.Changed {
				return errors.New("SSH boot recovery uses the fixed protected configuration")
			}
			apply := cmd.Flags().Changed("approve-plan")
			if !sshRecoveryDigest.MatchString(plan) || (apply && !sshRecoveryDigest.MatchString(approval)) || (cmd.Flags().Changed("witness-sha256") && !sshRecoveryDigest.MatchString(witness)) {
				return errors.New("SSH boot recovery requires complete lowercase SHA-256 values")
			}
			if err := config.VerifyNativeUpdateDebt(cmd.Context()); err != nil {
				return err
			}
			s, err := review(cmd.Context(), plan, witness, approval)
			if err != nil {
				return err
			}
			operation := "witness-existing-boot"
			if witness != "" {
				operation = "authorize-new-boot-target"
			}
			if s.PlanSHA256 != plan || s.Operation != operation || s.Durable != apply || !sshRecoveryDigest.MatchString(s.ApprovalSHA256) || (apply && s.ApprovalSHA256 != approval) {
				return sshpolicy.ErrInventoryUnsafe
			}
			if witness != "" && s.WitnessSHA256 != witness || witness == "" && (sshRecoveryDigest.MatchString(s.WitnessSHA256) != apply) || (apply && witness != "") != sshRecoveryDigest.MatchString(s.RecoverySHA256) {
				return sshpolicy.ErrInventoryUnsafe
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(s)
		},
	}
	command.Flags().StringVar(&plan, "plan-sha256", "", "Original independently reviewed V3 migration plan SHA-256")
	command.Flags().StringVar(&witness, "witness-sha256", "", "Exact durable witness of the original boot and interrupted inverse")
	command.Flags().StringVar(&approval, "approve-plan", "", "Exact independently reviewed SHA-256 for the current witness or new target")
	_ = command.MarkFlagRequired("plan-sha256")
	return command
}
