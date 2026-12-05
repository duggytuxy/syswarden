//go:build linux

package cmd

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/spf13/cobra"
	"syswarden-cli/config"
	"syswarden-cli/pkg/system"
)

var registeredAPKHookDirectoryRelease *cobra.Command

func newAPKHookDirectoryReleaseCommand(release func(context.Context, string, string) (system.APKHookDirectoryRelease, error)) *cobra.Command {
	var execution, approval string
	cmd := &cobra.Command{
		Use:   "finish-hook-directory",
		Short: "Review or finish release of an original historical APK hook directory marker",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !inactiveAPKDigest(execution) || cmd.Flags().Changed("approve") && !inactiveAPKDigest(approval) {
				return errors.New("select the exact original execution SHA-256 and, when applying, its current review SHA-256")
			}
			if f := cmd.Flag("config"); f != nil && f.Changed {
				return errors.New("APK hook directory release uses the fixed native host")
			}
			out, err := release(cmd.Context(), execution, approval)
			if err != nil {
				return err
			}
			if out.Plan.Schema != config.APKHookMarkerReleaseSchema || out.Plan.ExecutionSHA256 != execution || !inactiveAPKDigest(out.ApprovalSHA256) || approval != "" && approval != out.ApprovalSHA256 {
				return errors.New("APK hook directory review differs from its exact original execution")
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		},
	}
	cmd.Flags().StringVar(&execution, "execution-sha256", "", "Exact SHA-256 of the approved original historical upgrade execution plan")
	cmd.Flags().StringVar(&approval, "approve", "", "Exact SHA-256 from the current review by this original archived CLI")
	return cmd
}
