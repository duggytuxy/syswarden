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

func newSSHExchangeRecoveryInspectionCommand(inspect func(context.Context, string, string, string) (sshpolicy.RestorationExchangeRecoveryPreview, error)) *cobra.Command {
	var plan, recovery, enrollment string
	command := &cobra.Command{
		Use: "inspect-restoration-exchange", Short: "Review an append-only recovery generation for an interrupted restoration exchange",
		Long: "Inspect exact preserved exchange history and the current qualified restored generation without changing files, signalling SSH or authenticating. Review the generation SHA-256 independently before passing it to restore-accepted with a new private exchange directory. Earlier challenges, receipts and acceptance records remain unchanged. A preview is not recovery acceptance.",
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("config"); flag != nil && flag.Changed {
				return errors.New("SSH exchange recovery uses fixed protected inputs and does not accept --config")
			}
			for _, digest := range []string{plan, recovery, enrollment} {
				if !sshRecoveryDigest.MatchString(digest) {
					return errors.New("SSH exchange recovery inspection requires exact independently approved lowercase SHA-256 values")
				}
			}
			if inspect == nil {
				return errors.New("SSH exchange recovery inspection is unavailable")
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if err := config.VerifyNativeUpdateDebt(cmd.Context()); err != nil {
				return err
			}
			preview, err := inspect(cmd.Context(), plan, recovery, enrollment)
			if err != nil {
				return err
			}
			if preview.Schema != 1 || preview.PlanSHA256 != plan || preview.RecoverySHA256 != recovery || preview.Generation < 1 ||
				!sshRecoveryDigest.MatchString(preview.GenerationSHA256) || len(preview.PreviousRecords) == 0 || !preview.RecoveryRequired {
				return sshpolicy.ErrInventoryUnsafe
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(preview)
		},
	}
	command.Flags().StringVar(&plan, "plan-sha256", "", "Original independently reviewed migration plan SHA-256")
	command.Flags().StringVar(&recovery, "recovery-sha256", "", "Exact independently reviewed original-policy recovery SHA-256")
	command.Flags().StringVar(&enrollment, "enrollment-sha256", "", "Exact separately provisioned public restoration controller enrollment SHA-256")
	for _, name := range []string{"plan-sha256", "recovery-sha256", "enrollment-sha256"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}
