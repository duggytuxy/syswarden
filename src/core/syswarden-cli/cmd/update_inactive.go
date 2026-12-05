package cmd

import (
	"context"
	"errors"
	"fmt"

	"syswarden-cli/pkg/firewall"
	"syswarden-cli/pkg/system"

	"github.com/spf13/cobra"
)

type inactiveAPKOperations struct {
	prepareHistorical func(context.Context, string, string, string, string) error
	prepare           func(context.Context, string, string) error
	review            func(context.Context, string) (*system.APKTransitionExecutionReview, error)
	apply             func(context.Context, string) error
	recover           func(context.Context, string, string) (*system.APKInactiveRecoveryReview, error)
}

func inactiveAPKDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range []byte(value) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// A retained preparation is a successful preparation step only when it is the
// sole error leaf. A joined cancellation, custody or close failure stays fatal.
func inactiveAPKPreparedResult(err error) *system.APKTransitionApprovalRequiredError {
	for depth := 0; err != nil && depth < 16; depth++ {
		if prepared, ok := err.(*system.APKTransitionApprovalRequiredError); ok {
			if prepared != nil && inactiveAPKDigest(prepared.PlanSHA256) && prepared.Directory == "/var/backups/syswarden-apk-transitions-v1/"+prepared.PlanSHA256 {
				return prepared
			}
			return nil
		}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			children := joined.Unwrap()
			if len(children) != 1 {
				return nil
			}
			err = children[0]
		} else {
			err = errors.Unwrap(err)
		}
	}
	return nil
}

func inactiveAPKPlanArgs(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return err
	}
	if !inactiveAPKDigest(args[0]) {
		return errors.New("the plan requires exactly 64 lowercase hexadecimal SHA-256 characters")
	}
	return nil
}

var registeredInactiveAPKRecoveryCmd *cobra.Command

func newInactiveAPKUpdateCommand(operations inactiveAPKOperations) *cobra.Command {
	parent, _ := newInactiveAPKUpdateCommandWithRecovery(operations)
	return parent
}

func newInactiveAPKUpdateCommandWithRecovery(operations inactiveAPKOperations) (*cobra.Command, *cobra.Command) {
	parent := &cobra.Command{Use: "inactive", Short: "Review and update an inactive Alpine installation", Long: "Preserve an already inactive Alpine installation. Preparation, execution approval and recovery review are separate steps. No list, VPN, SSH hardening, service or schedule is activated. Active or ambiguous installations are refused.", Args: cobra.NoArgs}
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
				return errors.New("historical inactive preparation is unavailable")
			}
			err = operations.prepareHistorical(cmd.Context(), bundle, version, sourceBundle, sourceVersion)
		} else {
			if operations.prepare == nil {
				return errors.New("inactive preparation is unavailable")
			}
			err = operations.prepare(cmd.Context(), bundle, version)
		}
		if prepared := inactiveAPKPreparedResult(err); prepared != nil {
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if sourceBundle != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Preparation: %s\nPreparation SHA-256: %s\nNo package transaction performed. Use the same authenticated external candidate executable for 'update inactive review %s', subsequent apply and any pre-dispatch source recovery.\n", prepared.Directory, prepared.PlanSHA256, prepared.PlanSHA256)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Preparation: %s\nPreparation SHA-256: %s\nNo package transaction performed. Review this preparation with 'syswarden update inactive review %s'.\n", prepared.Directory, prepared.PlanSHA256, prepared.PlanSHA256)
			}
			return nil
		}
		if err == nil {
			return errors.New("inactive preparation returned without a retained proposal")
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
			return errors.New("inactive preparation review is unavailable")
		}
		result, err := operations.review(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if result == nil || !inactiveAPKDigest(result.PlanSHA256) || result.PreparationSHA256 != args[0] || result.RuntimeActivationPending {
			return errors.New("inactive execution review is incomplete")
		}
		if result.RetiresHistoricalLaunchers {
			fmt.Fprintln(cmd.OutOrStdout(), "Approving this execution transfers the original /usr/local/bin/syswarden and /usr/local/bin/syswarden-tui links from the signed historical APK to SysWarden. Removal will retire only their reviewed filesystem generations while both names remain free of other package claims.")
		}
		if result.PublishesManagedHook {
			fmt.Fprintln(cmd.OutOrStdout(), "After native commit, the coordinator will publish the recovery hook in the original shared directory. Removal will verify the published file and preserve its directory.")
		}
		if result.PreservesHookDirectory {
			fmt.Fprintln(cmd.OutOrStdout(), "The original shared APK hook directory will retain the empty, mode 0600 transition gate under a hidden name. After native removal, use the retained original CLI to review and approve release of that one marker.")
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Execution proposal: %s\nSHA-256: %s\nNo package transaction performed. Review the proposal before approving it with 'syswarden update inactive apply %s'.\n", result.Directory, result.PlanSHA256, result.PlanSHA256)
		return nil
	}}
	apply := &cobra.Command{Use: "apply EXECUTION_SHA256", Short: "Approve and execute the exact retained inactive update", Args: inactiveAPKPlanArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := inactiveAPKPlanArgs(cmd, args); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if operations.apply == nil {
			return errors.New("inactive execution is unavailable")
		}
		if err := operations.apply(cmd.Context(), args[0]); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), "The approved package update completed and remains inactive. Configuration activation requires a separate review.")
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
			return errors.New("inactive recovery is unavailable")
		}
		result, err := operations.recover(cmd.Context(), args[0], approval)
		if err != nil {
			return err
		}
		if result == nil || !inactiveAPKDigest(result.SHA256) || len(result.Record) == 0 {
			return errors.New("inactive recovery review is incomplete")
		}
		if approval != "" {
			if result.SHA256 != approval {
				return errors.New("inactive recovery did not bind the requested review")
			}
			if result.SourceRestoration {
				fmt.Fprintln(cmd.OutOrStdout(), "The reviewed original source is restored. No package transaction was dispatched; the candidate was not installed.")
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "The reviewed native result is closed. APK was not replayed and the installation remains inactive.")
			}
		} else {
			fmt.Fprint(cmd.OutOrStdout(), string(result.Record))
			fmt.Fprintf(cmd.OutOrStdout(), "Recovery review SHA-256: %s\nNo recovery performed. Approve only this review with 'syswarden update inactive recover %s --approve %s'.\n", result.SHA256, args[0], result.SHA256)
		}
		return nil
	}}
	recoverCmd.Flags().StringVar(&approval, "approve", "", "explicit approval of the separate recovery-review digest")
	parent.AddCommand(prepare, review, apply, recoverCmd)
	return parent, recoverCmd
}

func init() {
	observer := firewall.ObserveInactiveNativeNFT
	parent, recovery := newInactiveAPKUpdateCommandWithRecovery(inactiveAPKOperations{
		prepareHistorical: func(ctx context.Context, bundle, version, sourceBundle, sourceVersion string) error {
			return system.PrepareInactiveAPKUpdateWithSource(ctx, bundle, version, sourceBundle, sourceVersion, observer)
		},
		prepare: func(ctx context.Context, bundle, version string) error {
			return system.PrepareInactiveAPKUpdate(ctx, bundle, version, observer)
		},
		review: func(ctx context.Context, digest string) (*system.APKTransitionExecutionReview, error) {
			return system.ReviewInactiveAPKUpdate(ctx, digest, observer)
		},
		apply: func(ctx context.Context, digest string) error {
			return system.ApplyInactiveAPKUpdate(ctx, digest, observer)
		},
		recover: func(ctx context.Context, digest, approval string) (*system.APKInactiveRecoveryReview, error) {
			return system.RecoverInactiveAPKUpdate(ctx, digest, approval, observer)
		},
	})
	registeredInactiveAPKRecoveryCmd = recovery
	updateCmd.AddCommand(parent)
}
