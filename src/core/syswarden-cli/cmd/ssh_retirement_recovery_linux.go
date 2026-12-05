//go:build linux

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"syswarden-cli/config"
	"syswarden-cli/pkg/sshpolicy"

	"github.com/spf13/cobra"
)

func newSSHRetirementRecoveryCommand(inspect func(context.Context, string) (sshpolicy.RetirementRecovery, error), recover func(context.Context, string, string) (sshpolicy.RetirementRecovery, error)) *cobra.Command {
	var approved, retirement string
	command := &cobra.Command{
		Use: "recover-retirement", Short: "Inspect or finish an existing private SSH archive relocation",
		Long: "Without approval, inspect the unique incomplete retirement in the fixed protected store. An optional retirement SHA-256 selects exact existing custody, including a completed archive whose final synchronization was interrupted. Independently review the returned approval SHA-256, then pass --approve-plan. Recovery preserves all history and only completes existing archival moves and synchronization. It never reloads SSH or proves current authenticated access.",
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("config"); flag != nil && flag.Changed {
				return errors.New("SSH retirement recovery uses fixed protected storage and does not accept --config")
			}
			apply := cmd.Flags().Changed("approve-plan")
			if (apply && !sshRecoveryDigest.MatchString(approved)) || (cmd.Flags().Changed("retirement-sha256") && !sshRecoveryDigest.MatchString(retirement)) {
				return errors.New("SSH retirement recovery requires exact lowercase SHA-256 values")
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if err := config.VerifyNativeUpdateDebt(cmd.Context()); err != nil {
				return err
			}
			var result sshpolicy.RetirementRecovery
			var err error
			if apply {
				if recover == nil {
					return errors.New("SSH retirement recovery is unavailable")
				}
				result, err = recover(cmd.Context(), retirement, approved)
			} else {
				if inspect == nil {
					return errors.New("SSH retirement inspection is unavailable")
				}
				result, err = inspect(cmd.Context(), retirement)
			}
			if err != nil {
				return err
			}
			if result.Schema != 1 || result.Operation != "finish-private-archive" || result.CurrentAccessVerified || (apply && (!result.ArchivalComplete || result.RecoveryRequired || result.Pending)) || (!apply && result.ArchivalComplete) {
				return sshpolicy.ErrInventoryUnsafe
			}
			if result.Pending && (!result.RecoveryRequired || !sshRecoveryDigest.MatchString(result.ApprovalSHA256) || !sshRecoveryDigest.MatchString(result.RetirementSHA256)) {
				return sshpolicy.ErrInventoryUnsafe
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	command.Flags().StringVar(&retirement, "retirement-sha256", "", "Select an exact existing private retirement by its digest, never a pathname")
	command.Flags().StringVar(&approved, "approve-plan", "", "Exact independently reviewed current archival recovery inspection SHA-256")
	return command
}
