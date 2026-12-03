//go:build linux && amd64

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

var registeredAPKPreparationInspection, registeredAPKPreparationRecovery *cobra.Command

func newAPKPreparationRecoveryCommands(inspect func(context.Context, string) (*system.APKPreparationInterruptionReview, error), finish func(context.Context, string, string) error) (*cobra.Command, *cobra.Command) {
	var record, commit, approval string
	check := func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if f := cmd.Flag("config"); f != nil && f.Changed {
			return errors.New("APK preparation recovery uses the fixed protected host")
		}
		return nil
	}
	review := &cobra.Command{
		Use: "inspect-preparation", Short: "Inspect an interrupted APK retirement by exact record digest", Args: check,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !inactiveAPKDigest(record) {
				return errors.New("--record-sha256 requires the exact lowercase SHA-256 of the retained intent or commit")
			}
			r, err := inspect(cmd.Context(), record)
			if err != nil {
				return err
			}
			if r == nil || r.Schema != "syswarden-apk-preparation-interruption-review/v1" || r.CommitSHA256 != record && (r.CommitSHA256 != "" || r.IntentSHA256 != record) || r.ApprovalSHA256 != "" && (!inactiveAPKDigest(r.ApprovalSHA256) || r.CommitSHA256 != record) {
				return errors.New("APK preparation review differs from the selected record")
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(r); err != nil {
				return err
			}
			if r.ApprovalSHA256 != "" {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "To finish this reviewed preparation recovery, run sudo syswarden recover-removal apk finish-preparation --commit-sha256 %s --approve %s\n", r.CommitSHA256, r.ApprovalSHA256)
			}
			return err
		},
	}
	review.Flags().StringVar(&record, "record-sha256", "", "SHA-256 of the retained commit.json or, before its publication, intent.json")
	apply := &cobra.Command{
		Use: "finish-preparation", Short: "Finish a reviewed terminal APK preparation after reboot", Args: check,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !inactiveAPKDigest(commit) || !inactiveAPKDigest(approval) {
				return errors.New("--commit-sha256 and --approve require exact lowercase SHA-256 values")
			}
			if err := finish(cmd.Context(), commit, approval); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "The terminal preparation catalog and gate cleanup passed the ordinary native debt checks. The private archive remains in place.")
			return err
		},
	}
	apply.Flags().StringVar(&commit, "commit-sha256", "", "SHA-256 of the independently retained terminal commit.json")
	apply.Flags().StringVar(&approval, "approve", "", "approval SHA-256 from inspect-preparation on this boot")
	return review, apply
}
