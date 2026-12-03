//go:build linux

package cmd

import (
	"context"
	"errors"
	"fmt"

	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var registeredDEBRemovalFinishCmd *cobra.Command

func init() {
	deb := &cobra.Command{Use: "deb", Short: "Inspect a Debian package removal with retained original evidence"}
	registeredDEBRemovalFinishCmd = newDEBRemovalFinishCommand(system.InspectNativeDEBRemoval, system.RecoverNativeDEBRemoval)
	registeredDEBHistoryCmd = newDEBHistoryCommand()
	deb.AddCommand(registeredDEBRemovalFinishCmd, registeredDEBHistoryCmd)
	recoverRemovalCmd.AddCommand(deb)
}

func debRemovalApproval(cmd *cobra.Command) (string, error) {
	approvals, err := cmd.Flags().GetStringArray("approve")
	if err != nil {
		return "", err
	}
	var other string
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if f.Name != "approve" {
			other = f.Name
		}
	})
	if other != "" {
		return "", fmt.Errorf("Debian removal recovery cannot use --%s", other)
	}
	if !cmd.Flags().Changed("approve") {
		return "", nil
	}
	if len(approvals) != 1 || !inactiveAPKDigest(approvals[0]) {
		return "", errors.New("supply exactly one reviewed lowercase SHA-256 with --approve")
	}
	return approvals[0], nil
}

func newDEBRemovalFinishCommand(inspect func(context.Context) (system.NativeDEBRemovalReview, error), recover func(context.Context, string) error) *cobra.Command {
	cmd := &cobra.Command{
		Use: "finish", Short: "Review or finish an interrupted Debian removal from an independently trusted original CLI",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			approval, err := debRemovalApproval(cmd)
			if err != nil {
				return err
			}
			if approval != "" {
				return recover(cmd.Context(), approval)
			}
			review, err := inspect(cmd.Context())
			if err != nil {
				return err
			}
			if !inactiveAPKDigest(review.ApprovalSHA256) || !inactiveAPKDigest(review.ArchiveSHA256) || !inactiveAPKDigest(review.StatusSHA256) {
				return errors.New("Debian removal review returned incomplete evidence")
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Package %s %s\nOriginal archive SHA-256 %s\nCurrent dpkg status SHA-256 %s\nOriginal barrier location %s\nProposed operation %s\n\nTo apply this review, use the same independently trusted CLI with recover-removal deb finish --approve %s\n", review.Package, review.Version, review.ArchiveSHA256, review.StatusSHA256, review.BarrierLocation, review.Action, review.ApprovalSHA256)
			return err
		},
	}
	cmd.Flags().StringArray("approve", nil, "Approve one exact SHA-256 from the current review")
	return cmd
}

func prepareDEBRemovalFinishCommand(cmd *cobra.Command) error {
	approval, err := debRemovalApproval(cmd)
	if err != nil {
		return err
	}
	if err := enforceNativeUpdateDebt(cmd); err != nil {
		return err
	}
	if approval != "" {
		return preflightWireGuardPolicyTransition()
	}
	return nil
}
