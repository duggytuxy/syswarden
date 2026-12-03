package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var erasedAPKBarrierCommand *cobra.Command

func init() {
	erasedAPKBarrierCommand = newErasedAPKBarrierCommand()
	recoverRemovalCmd.AddCommand(erasedAPKBarrierCommand)
}

func exactErasedAPKBarrierCommand(cmd *cobra.Command) bool {
	if cmd == nil || cmd != erasedAPKBarrierCommand {
		return false
	}
	approval, err := cmd.Flags().GetString("approve")
	exact := err == nil && (!cmd.Flags().Changed("approve") && approval == "" || inactiveAPKDigest(approval))
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if f.Name != "approve" {
			exact = false
		}
	})
	return exact
}

func newErasedAPKBarrierCommand() *cobra.Command {
	var approval string
	cmd := &cobra.Command{
		Use: "archive-apk-removal-barrier", Short: "Preserve reviewed directories and archive the original barrier after historical APK erasure",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !exactErasedAPKBarrierCommand(cmd) || cmd.Context() == nil || cmd.Context().Value(apkOperatorRetentionContext{}) != true {
				return errors.New("APK barrier disposition requires authenticated post-erase recovery")
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
			defer cancel()
			output, err := system.FinalizeErasedAPKBarrier(ctx, approval, firewall.VerifyErasedAPKBarrierFirewall)
			if err != nil {
				return err
			}
			wire, err := json.MarshalIndent(output, "", "  ")
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), string(wire)); err != nil {
				return err
			}
			if output.Stage == "closed" {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Review each directory to preserve in place. Using this same retained executable, apply the barrier disposition with recover-removal archive-apk-removal-barrier --approve %s\n", output.PlanSHA256)
			return err
		},
	}
	cmd.Flags().StringVar(&approval, "approve", "", "Approve the exact current barrier disposition SHA-256")
	return cmd
}
