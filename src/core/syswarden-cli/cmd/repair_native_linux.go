//go:build linux

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

type nativeRepairOperations struct {
	recover func(context.Context, string, string) (*system.NativeRepairReview, error)
	apply   func(context.Context, string) (*system.NativeRepairResult, error)
	prepare func(context.Context, system.NativeRepairRequest) (*system.NativeRepairReview, error)
	review  func(context.Context, string) (*system.NativeRepairReview, error)
}

func validNativeRepairReview(review *system.NativeRepairReview) bool {
	if review == nil || !review.ActivationAuthorityUnchanged || !inactiveAPKDigest(review.SHA256) || len(review.Record) == 0 || len(review.Record) > 4<<20 {
		return false
	}
	digest := sha256.Sum256(review.Record)
	return hex.EncodeToString(digest[:]) == review.SHA256
}

func nativeRepairSelectors(cmd *cobra.Command) error {
	if flag := cmd.Flag("config"); flag != nil && flag.Changed {
		return errors.New("native repair uses fixed protected host inputs and does not accept --config")
	}
	return nil
}

func nativeRepairPlanArgs(cmd *cobra.Command, args []string) error {
	if err := nativeRepairSelectors(cmd); err != nil {
		return err
	}
	return inactiveAPKPlanArgs(cmd, args)
}

func newNativeRepairCommand(operations nativeRepairOperations) *cobra.Command {
	parent := &cobra.Command{Use: "native", Short: "Prepare an exact DEB reinstall from a closed update origin", Long: "Reauthenticate the original signed archive retained by one completed native update. Preserve the original runtime, administrator policy and existing activation authority. Fresh-install provenance, changed payload, interrupted native state and partly configured packages remain unsupported.", Args: cobra.NoArgs}
	var request system.NativeRepairRequest
	prepareArgs := func(cmd *cobra.Command, args []string) error {
		if err := nativeRepairSelectors(cmd); err != nil {
			return err
		}
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if request.Mode != "active" && request.Mode != "inactive" {
			return errors.New("--mode must explicitly select active or inactive")
		}
		if !inactiveAPKDigest(request.OriginUpdateSHA256) {
			return errors.New("--origin-update requires the exact completed update execution SHA-256")
		}
		return nil
	}
	prepare := &cobra.Command{Use: "prepare", Short: "Retain an authenticated original-archive preparation", Args: prepareArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := prepareArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.prepare == nil {
			return errors.New("native repair preparation is unavailable")
		}
		review, err := operations.prepare(cmd.Context(), request)
		if err != nil {
			return err
		}
		if !validNativeRepairReview(review) {
			return errors.New("native repair preparation did not return its exact retained record")
		}
		fmt.Fprint(cmd.OutOrStdout(), string(review.Record))
		fmt.Fprintf(cmd.OutOrStdout(), "Preparation SHA-256: %s\nNo package transaction performed. Review with 'syswarden repair native review %s'.\n", review.SHA256, review.SHA256)
		return nil
	}}
	prepare.Flags().StringVar(&request.Mode, "mode", "", "explicit active or inactive original-runtime policy")
	prepare.Flags().StringVar(&request.OriginUpdateSHA256, "origin-update", "", "exact completed update execution SHA-256; no replacement bundle")
	reviewCmd := &cobra.Command{Use: "review PREPARATION_SHA256", Short: "Reobserve the exact original state for independent execution review", Args: nativeRepairPlanArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := nativeRepairPlanArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.review == nil {
			return errors.New("native repair review is unavailable")
		}
		review, err := operations.review(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if !validNativeRepairReview(review) || review.SHA256 == args[0] {
			return errors.New("native repair review did not produce a separate execution proposal")
		}
		fmt.Fprint(cmd.OutOrStdout(), string(review.Record))
		fmt.Fprintf(cmd.OutOrStdout(), "Execution SHA-256: %s\nNo package transaction performed. Existing activation authority is unchanged. Approve only this reviewed proposal with 'syswarden repair native apply %s'.\n", review.SHA256, review.SHA256)
		return nil
	}}
	apply := &cobra.Command{Use: "apply EXECUTION_SHA256", Short: "Approve the exact original-archive reinstall", Args: nativeRepairPlanArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := nativeRepairPlanArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.apply == nil {
			return errors.New("native repair application is unavailable")
		}
		result, err := operations.apply(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if result == nil || result.ExecutionSHA256 != args[0] || !result.ActivationAuthorityUnchanged {
			return errors.New("native repair did not prove the exact original-policy result")
		}
		fmt.Fprintln(cmd.OutOrStdout(), "The exact original native archive was reinstalled. Original runtime and administrator protection were preserved. Existing activation authority is unchanged.")
		return nil
	}}
	var recoveryApproval string
	recoveryArgs := func(cmd *cobra.Command, args []string) error {
		if err := nativeRepairPlanArgs(cmd, args); err != nil {
			return err
		}
		if (cmd.Flags().Changed("approve") || recoveryApproval != "") && !inactiveAPKDigest(recoveryApproval) {
			return errors.New("--approve requires the exact separate recovery review SHA-256")
		}
		return nil
	}
	recoverCmd := &cobra.Command{Use: "recover EXECUTION_SHA256", Short: "Review exact repair closure without replaying the package manager", Args: recoveryArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := recoveryArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.recover == nil {
			return errors.New("native repair recovery is unavailable")
		}
		review, err := operations.recover(cmd.Context(), args[0], recoveryApproval)
		if err != nil {
			return err
		}
		if !validNativeRepairReview(review) || review.SHA256 == args[0] || recoveryApproval != "" && review.SHA256 != recoveryApproval {
			return errors.New("native repair recovery did not bind its separate exact review")
		}
		if recoveryApproval == "" {
			fmt.Fprint(cmd.OutOrStdout(), string(review.Record))
			fmt.Fprintf(cmd.OutOrStdout(), "Recovery review SHA-256: %s\nNo recovery performed. Approve only this review with 'syswarden repair native recover %s --approve %s'.\n", review.SHA256, args[0], review.SHA256)
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), "The independently reviewed repair state is closed. No package transaction was replayed. Existing activation authority is unchanged.")
		}
		return nil
	}}
	recoverCmd.Flags().StringVar(&recoveryApproval, "approve", "", "explicit approval of the separate no-replay recovery review")
	parent.AddCommand(prepare, reviewCmd, apply, recoverCmd)
	return parent
}

var repairCmd = &cobra.Command{Use: "repair", Short: "Review bounded native package repair", Args: cobra.NoArgs}
var nativeRepairCmd *cobra.Command
var registeredNativeRepairRecoveryCmd *cobra.Command

func init() {
	observer := firewall.ObserveActivationNFT
	nativeRepairCmd = newNativeRepairCommand(nativeRepairOperations{
		recover: func(ctx context.Context, digest, approval string) (*system.NativeRepairReview, error) {
			return system.RecoverNativeRepair(ctx, digest, approval, observer)
		},
		apply: func(ctx context.Context, digest string) (*system.NativeRepairResult, error) {
			return system.ApplyNativeRepair(ctx, digest, observer)
		},
		prepare: func(ctx context.Context, request system.NativeRepairRequest) (*system.NativeRepairReview, error) {
			return system.PrepareNativeRepair(ctx, request, observer)
		},
		review: func(ctx context.Context, digest string) (*system.NativeRepairReview, error) {
			return system.ReviewNativeRepair(ctx, digest, observer)
		},
	})
	registeredNativeRepairRecoveryCmd, _, _ = nativeRepairCmd.Find([]string{"recover"})
	repairCmd.AddCommand(nativeRepairCmd)
	rootCmd.AddCommand(repairCmd)
}
