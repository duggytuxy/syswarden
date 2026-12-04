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

type nativeUpdateOperations struct {
	prepare func(context.Context, system.NativeUpdateRequest) (*system.NativeUpdateReview, error)
	review  func(context.Context, string) (*system.NativeUpdateReview, error)
	apply   func(context.Context, string) (*system.NativeUpdateResult, error)
	recover func(context.Context, string, string) (*system.NativeUpdateReview, error)
}

func validNativeUpdateReview(review *system.NativeUpdateReview) bool {
	if review == nil || !review.RuntimeActivationPending || !inactiveAPKDigest(review.SHA256) || len(review.Record) == 0 || len(review.Record) > 4<<20 {
		return false
	}
	digest := sha256.Sum256(review.Record)
	return hex.EncodeToString(digest[:]) == review.SHA256
}

func nativeUpdateSelectors(cmd *cobra.Command) error {
	if flag := cmd.Flag("config"); flag != nil && flag.Changed {
		return errors.New("native updates use fixed protected host inputs and do not accept --config")
	}
	return nil
}

func nativeUpdatePlanArgs(cmd *cobra.Command, args []string) error {
	if err := nativeUpdateSelectors(cmd); err != nil {
		return err
	}
	return inactiveAPKPlanArgs(cmd, args)
}

func newNativeUpdateCommand(operations nativeUpdateOperations) *cobra.Command {
	parent := &cobra.Command{Use: "native", Short: "Review a source-bound native payload update", Long: "Authenticate the installed source and candidate archives for a separately approved DEB transaction. Preserve administrator configuration and the original running protection. Candidate runtime activation requires a later explicit configuration review. For a cooperative syswarden-base RPM, prepare checks the pair against the installed state and reports the first unmet prerequisite. Online RPM execution is blocked. On a local QEMU target, rpm-rescue handles stopped upgrades of either inactive cooperative RPM and an exact reinstall of a base RPM from a cold-closed upgrade. See rpm-rescue --help.", Args: cobra.NoArgs}
	var request system.NativeUpdateRequest
	prepareArgs := func(cmd *cobra.Command, args []string) error {
		if err := nativeUpdateSelectors(cmd); err != nil {
			return err
		}
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if request.Mode != "active" && request.Mode != "inactive" {
			return errors.New("--mode must explicitly select active or inactive")
		}
		if request.SourceBundle == "" || request.SourceVersion == "" || request.CandidateBundle == "" || request.CandidateVersion == "" {
			return errors.New("both exact source and candidate versions and signed local bundles are required")
		}
		return nil
	}
	prepare := &cobra.Command{Use: "prepare", Short: "Retain an authenticated source and candidate proposal", Args: prepareArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := prepareArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.prepare == nil {
			return errors.New("native preparation is unavailable")
		}
		review, err := operations.prepare(cmd.Context(), request)
		if err != nil {
			return err
		}
		if !validNativeUpdateReview(review) {
			return errors.New("native preparation did not return its exact retained record")
		}
		fmt.Fprint(cmd.OutOrStdout(), string(review.Record))
		fmt.Fprintf(cmd.OutOrStdout(), "Preparation SHA-256: %s\nNo package transaction performed. Review with 'syswarden update native review %s'.\n", review.SHA256, review.SHA256)
		return nil
	}}
	prepare.Flags().StringVar(&request.Mode, "mode", "", "explicit active or inactive source-runtime policy")
	prepare.Flags().StringVar(&request.SourceBundle, "source-bundle", "", "protected signed bundle for the exact installed source")
	prepare.Flags().StringVar(&request.SourceVersion, "source-version", "", "exact installed source version")
	prepare.Flags().StringVar(&request.CandidateBundle, "candidate-bundle", "", "protected signed bundle for the candidate; no network fallback")
	prepare.Flags().StringVar(&request.CandidateVersion, "candidate-version", "", "exact candidate version")
	reviewCmd := &cobra.Command{Use: "review PREPARATION_SHA256", Short: "Bind the reviewed source preparation to an execution proposal", Args: nativeUpdatePlanArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := nativeUpdatePlanArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.review == nil {
			return errors.New("native review is unavailable")
		}
		review, err := operations.review(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if !validNativeUpdateReview(review) || review.SHA256 == args[0] {
			return errors.New("native review did not produce a separate execution proposal")
		}
		fmt.Fprint(cmd.OutOrStdout(), string(review.Record))
		fmt.Fprintf(cmd.OutOrStdout(), "Execution SHA-256: %s\nNo package transaction performed. Approve only the reviewed proposal with 'syswarden update native apply %s'.\n", review.SHA256, review.SHA256)
		return nil
	}}
	apply := &cobra.Command{Use: "apply EXECUTION_SHA256", Short: "Execute the exact reviewed native payload transaction", Args: nativeUpdatePlanArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := nativeUpdatePlanArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.apply == nil {
			return errors.New("native execution is unavailable")
		}
		result, err := operations.apply(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if result == nil || result.ExecutionSHA256 != args[0] || !result.RuntimeActivationPending {
			return errors.New("native execution did not prove its exact payload-only result")
		}
		fmt.Fprintln(cmd.OutOrStdout(), "The approved native payload update completed. Original runtime state and administrator protection were preserved. Candidate runtime activation remains pending and requires a separate configuration review.")
		return nil
	}}
	var approval string
	recoverArgs := func(cmd *cobra.Command, args []string) error {
		if err := nativeUpdatePlanArgs(cmd, args); err != nil {
			return err
		}
		if (cmd.Flags().Changed("approve") || approval != "") && !inactiveAPKDigest(approval) {
			return errors.New("--approve requires the exact separate recovery-review SHA-256")
		}
		return nil
	}
	recoverCmd := &cobra.Command{Use: "recover EXECUTION_SHA256", Short: "Review a witnessed native result without replaying the package manager", Args: recoverArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := recoverArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.recover == nil {
			return errors.New("native recovery is unavailable")
		}
		review, err := operations.recover(cmd.Context(), args[0], approval)
		if err != nil {
			return err
		}
		if !validNativeUpdateReview(review) || review.SHA256 == args[0] || approval != "" && approval != review.SHA256 {
			return errors.New("native recovery did not bind its separate exact review")
		}
		if approval == "" {
			fmt.Fprint(cmd.OutOrStdout(), string(review.Record))
			fmt.Fprintf(cmd.OutOrStdout(), "Recovery review SHA-256: %s\nNo recovery performed. Approve only this review with 'syswarden update native recover %s --approve %s'.\n", review.SHA256, args[0], review.SHA256)
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), "The independently witnessed native result is closed. No package operation was replayed. Candidate runtime activation remains pending.")
		}
		return nil
	}}
	recoverCmd.Flags().StringVar(&approval, "approve", "", "explicit approval of the separate recovery-review digest")
	parent.AddCommand(prepare, reviewCmd, apply, recoverCmd)
	return parent
}

var nativeUpdateCmd *cobra.Command
var registeredRPMRescueGroup, registeredRPMRescueApply, registeredRPMRescueReturn *cobra.Command
var registeredRPMRescueReads map[*cobra.Command]bool

func init() {
	observer := firewall.ObserveActivationNFT
	nativeUpdateCmd = newNativeUpdateCommand(nativeUpdateOperations{
		prepare: func(ctx context.Context, request system.NativeUpdateRequest) (*system.NativeUpdateReview, error) {
			return system.PrepareNativeUpdate(ctx, request, observer)
		},
		review: func(ctx context.Context, digest string) (*system.NativeUpdateReview, error) {
			return system.ReviewNativeUpdate(ctx, digest, observer)
		},
		apply: func(ctx context.Context, digest string) (*system.NativeUpdateResult, error) {
			return system.ApplyNativeUpdate(ctx, digest, observer)
		},
		recover: func(ctx context.Context, digest, approval string) (*system.NativeUpdateReview, error) {
			return system.RecoverNativeUpdate(ctx, digest, approval, observer)
		},
	})
	rpmRescue := newNativeRPMRescueCommand(func(ctx context.Context, request system.NativeUpdateRequest) (*system.NativeUpdateReview, error) {
		return system.PrepareNativeRPMRescue(ctx, request, observer)
	}, system.VerifyNativeRPMRescueScope)
	rpmRescue.AddCommand(newNativeRPMRepairPrepareCommand(observer))
	registeredRPMRescueGroup = rpmRescue
	registeredRPMRescueApply = newNativeRPMRescueApplyCommand()
	registeredRPMRescueReturn = newNativeRPMRescueReturnCommand(observer)
	registeredRPMRescueReads = map[*cobra.Command]bool{registeredRPMRescueReturn: true}
	for _, read := range rpmRescue.Commands() {
		registeredRPMRescueReads[read] = true
	}
	rpmRescue.AddCommand(registeredRPMRescueApply, registeredRPMRescueReturn)
	nativeUpdateCmd.AddCommand(rpmRescue)
	updateCmd.AddCommand(nativeUpdateCmd)
}
