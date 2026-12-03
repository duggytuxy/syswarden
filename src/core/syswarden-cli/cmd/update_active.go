package cmd

import (
	"context"
	"errors"
	"fmt"

	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

type activeAPKOperations struct {
	prepareHistorical func(context.Context, string, string, string, string) error
	prepare           func(context.Context, string, string) error
	review            func(context.Context, string) (*system.APKTransitionExecutionReview, error)
	apply             func(context.Context, string) (*system.APKActiveUpdateResult, error)
	recover           func(context.Context, string, string) (*system.APKActiveRecoveryReview, error)
}

var registeredActiveAPKRecoveryCmd *cobra.Command

func newActiveAPKUpdateCommand(operations activeAPKOperations) *cobra.Command {
	parent, _ := newActiveAPKUpdateCommandWithRecovery(operations)
	return parent
}

func newActiveAPKUpdateCommandWithRecovery(operations activeAPKOperations) (*cobra.Command, *cobra.Command) {
	parent := &cobra.Command{Use: "active", Short: "Review an Alpine payload update while preserving the running protection", Long: "Preserve the original Alpine daemon, policy and administrator protection while replacing only the authenticated native payload. Preparation, execution approval and recovery review are separate steps. The candidate runtime remains pending and requires a separate activation review. This command never restarts the daemon.", Args: cobra.NoArgs}
	var bundle, version, sourceBundle, sourceVersion string
	prepareArgs := func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if cmd.Flags().Changed("qualification-bundle") && bundle == "" || cmd.Flags().Changed("candidate-version") && version == "" || (bundle == "") != (version == "") {
			return errors.New("offline preparation requires nonempty --qualification-bundle and --candidate-version together")
		}
		if cmd.Flags().Changed("source-bundle") && sourceBundle == "" || cmd.Flags().Changed("source-version") && sourceVersion == "" || (sourceBundle == "") != (sourceVersion == "") || sourceBundle != "" && (sourceVersion != "v4.10.4" || bundle == "") {
			return errors.New("historical source requires paired --source-bundle and --source-version v4.10.4 with an explicit candidate bundle")
		}
		return nil
	}
	prepare := &cobra.Command{Use: "prepare", Short: "Authenticate and retain a candidate without installing it", Args: prepareArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := prepareArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		var err error
		if sourceBundle != "" {
			if operations.prepareHistorical == nil {
				return errors.New("historical active preparation is unavailable")
			}
			err = operations.prepareHistorical(cmd.Context(), bundle, version, sourceBundle, sourceVersion)
		} else {
			if operations.prepare == nil {
				return errors.New("active preparation is unavailable")
			}
			err = operations.prepare(cmd.Context(), bundle, version)
		}
		if prepared := inactiveAPKPreparedResult(err); prepared != nil {
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if sourceBundle != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Preparation: %s\nPreparation SHA-256: %s\nNo package transaction performed. Use the same authenticated external candidate executable for 'update active review %s', subsequent apply and any pre-dispatch source recovery.\n", prepared.Directory, prepared.PlanSHA256, prepared.PlanSHA256)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Preparation: %s\nPreparation SHA-256: %s\nNo package transaction performed. Review this preparation with 'syswarden update active review %s'.\n", prepared.Directory, prepared.PlanSHA256, prepared.PlanSHA256)
			}
			return nil
		}
		if err == nil {
			return errors.New("active preparation returned without a retained proposal")
		}
		return err
	}}
	prepare.Flags().StringVar(&bundle, "qualification-bundle", "", "protected local signed bundle; no network fallback")
	prepare.Flags().StringVar(&version, "candidate-version", "", "exact version required from the local bundle")
	prepare.Flags().StringVar(&sourceBundle, "source-bundle", "", "protected signed historical source bundle; no network fallback")
	prepare.Flags().StringVar(&sourceVersion, "source-version", "", "exact historical source version, currently v4.10.4")
	review := &cobra.Command{Use: "review PREPARATION_SHA256", Short: "Review retained preparation and produce a separate execution proposal", Args: inactiveAPKPlanArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := inactiveAPKPlanArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.review == nil {
			return errors.New("active preparation review is unavailable")
		}
		result, err := operations.review(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if result == nil || !inactiveAPKDigest(result.PlanSHA256) || result.PreparationSHA256 != args[0] || !result.RuntimeActivationPending {
			return errors.New("active execution review is incomplete")
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Execution proposal: %s\nSHA-256: %s\nNo package transaction performed. Review the proposal before approving it with 'syswarden update active apply %s'.\n", result.Directory, result.PlanSHA256, result.PlanSHA256)
		return nil
	}}
	apply := &cobra.Command{Use: "apply EXECUTION_SHA256", Short: "Approve and execute the exact retained active payload update", Args: inactiveAPKPlanArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := inactiveAPKPlanArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.apply == nil {
			return errors.New("active execution is unavailable")
		}
		result, err := operations.apply(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if result == nil || result.ExecutionSHA256 != args[0] || !result.RuntimeActivationPending {
			return errors.New("active payload result did not prove its exact scope")
		}
		fmt.Fprintln(cmd.OutOrStdout(), "The approved package payload update completed. The original daemon and protection remain active. The candidate runtime has not been activated; review configuration activation separately.")
		return nil
	}}
	var approval string
	recoveryArgs := func(cmd *cobra.Command, args []string) error {
		if err := inactiveAPKPlanArgs(cmd, args); err != nil {
			return err
		}
		if cmd.Flags().Changed("approve") && !inactiveAPKDigest(approval) || approval != "" && !inactiveAPKDigest(approval) {
			return errors.New("--approve requires the exact lowercase recovery-review SHA-256")
		}
		return nil
	}
	recoverCmd := &cobra.Command{Use: "recover EXECUTION_SHA256", Short: "Review a witnessed native result before approving terminal recovery", Long: "Review either positively witnessed native completion or an exact historical source fence before any native dispatch. --approve authorizes the separate review. Source restoration restores only the original executable permissions after full source and administrator-state revalidation. APK is never replayed; attempted or ambiguous native execution remains blocked.", Args: recoveryArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := recoveryArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.recover == nil {
			return errors.New("active recovery is unavailable")
		}
		result, err := operations.recover(cmd.Context(), args[0], approval)
		if err != nil {
			return err
		}
		if result == nil || !inactiveAPKDigest(result.SHA256) || len(result.Record) == 0 || result.RuntimeActivationPending == result.SourceRestoration {
			return errors.New("active recovery review is incomplete")
		}
		if approval != "" {
			if result.SHA256 != approval {
				return errors.New("active recovery did not bind the requested review")
			}
			if result.SourceRestoration {
				fmt.Fprintln(cmd.OutOrStdout(), "The reviewed original source is restored. No package transaction was dispatched; the candidate was not installed.")
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "The reviewed native payload result is closed. APK was not replayed. The original daemon and protection remain active; candidate runtime activation is still pending.")
			}
		} else {
			fmt.Fprint(cmd.OutOrStdout(), string(result.Record))
			fmt.Fprintf(cmd.OutOrStdout(), "Recovery review SHA-256: %s\nNo recovery performed. Approve only this review with 'syswarden update active recover %s --approve %s'.\n", result.SHA256, args[0], result.SHA256)
		}
		return nil
	}}
	recoverCmd.Flags().StringVar(&approval, "approve", "", "explicit approval of the separate recovery-review digest")
	parent.AddCommand(prepare, review, apply, recoverCmd)
	return parent, recoverCmd
}

func init() {
	observer := firewall.ObserveActivationNFT
	parent, recovery := newActiveAPKUpdateCommandWithRecovery(activeAPKOperations{
		prepareHistorical: func(ctx context.Context, bundle, version, sourceBundle, sourceVersion string) error {
			return system.PrepareActiveAPKUpdateWithSource(ctx, bundle, version, sourceBundle, sourceVersion, observer)
		},
		prepare: func(ctx context.Context, bundle, version string) error {
			return system.PrepareActiveAPKUpdate(ctx, bundle, version, observer)
		},
		review: func(ctx context.Context, digest string) (*system.APKTransitionExecutionReview, error) {
			return system.ReviewActiveAPKUpdate(ctx, digest, observer)
		},
		apply: func(ctx context.Context, digest string) (*system.APKActiveUpdateResult, error) {
			return system.ApplyActiveAPKUpdate(ctx, digest, observer)
		},
		recover: func(ctx context.Context, digest, approval string) (*system.APKActiveRecoveryReview, error) {
			return system.RecoverActiveAPKUpdate(ctx, digest, approval, observer)
		},
	})
	registeredActiveAPKRecoveryCmd = recovery
	updateCmd.AddCommand(parent)
}
