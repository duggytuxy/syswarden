//go:build linux

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

var registeredAPKRemovalInspectionCmd *cobra.Command

func newAPKRemovalInspectionCommand(inspect func(context.Context, string) (*system.APKRemovalRecoveryReview, error)) *cobra.Command {
	return newAPKRemovalInspectionCommandWithManager(inspect, nil)
}

func newAPKRemovalInspectionCommandWithManager(inspect func(context.Context, string) (*system.APKRemovalRecoveryReview, error), inspectManager func(context.Context, string) (*system.APKRemovalManagerReview, error)) *cobra.Command {
	return newAPKRemovalInspectionCommandWithProducer(inspect, inspectManager, nil)
}

func newAPKRemovalInspectionCommandWithProducer(inspect func(context.Context, string) (*system.APKRemovalRecoveryReview, error), inspectManager func(context.Context, string) (*system.APKRemovalManagerReview, error), inspectProducer func(context.Context, string) (*system.APKRemovalProducerReview, error)) *cobra.Command {
	var digest, managerDigest, producerDigest string
	command := &cobra.Command{
		Use:   "apk",
		Short: "Inspect retained APK removal evidence without changing the host",
		Long:  "Inspect one exact original journal, manager-preparation attempt or archival producer in the protected APK removal store. Manager and producer receipts report incomplete retained debt, without authenticating the receipt tail or proving live custody. This read-only command does not restore state, replay package operations, acknowledge a hook or clear recovery debt.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			selected := 0
			for _, name := range []string{"original-sha256", "manager-candidate-sha256", "producer-candidate-sha256"} {
				if cmd.Flags().Changed(name) {
					selected++
				}
			}
			if selected > 1 {
				return errors.New("select only one exact original, manager or producer SHA-256")
			}
			if cmd.Flags().Changed("producer-candidate-sha256") {
				if !inactiveAPKDigest(producerDigest) {
					return errors.New("provide an exact lowercase producer candidate SHA-256")
				}
				if inspectProducer == nil {
					return errors.New("APK archival producer inspection is unavailable")
				}
				review, err := inspectProducer(cmd.Context(), producerDigest)
				if err != nil {
					return err
				}
				if !validAPKRemovalProducerReview(review, producerDigest) {
					return errors.New("APK archival inspection returned an invalid incomplete-debt boundary")
				}
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				if err := encoder.Encode(review); err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "Inspection only. Recovery remains required; preserve the complete producer and manager directories. Observed archival bytes do not authenticate a receipt tail, establish live custody or authorize hook acknowledgment, removal or restoration.")
				return err
			}
			if cmd.Flags().Changed("manager-candidate-sha256") {
				if cmd.Flags().Changed("original-sha256") || !inactiveAPKDigest(managerDigest) {
					return errors.New("select only one exact lowercase SHA-256 with --original-sha256 or --manager-candidate-sha256")
				}
				if inspectManager == nil {
					return errors.New("APK manager preparation inspection is unavailable")
				}
				review, err := inspectManager(cmd.Context(), managerDigest)
				if err != nil {
					return err
				}
				if !validAPKRemovalManagerReview(review, managerDigest) {
					return errors.New("APK manager inspection returned an invalid incomplete-debt boundary")
				}
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				if err := encoder.Encode(review); err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "Inspection only. Recovery remains required; preserve the complete manager-preparation attempt. Receipt counts and recorded closure do not prove live custody or completed cleanup. No hook acknowledgment, removal or restoration is authorized.")
				return err
			}
			if !inactiveAPKDigest(digest) {
				return errors.New("provide the exact lowercase original SHA-256 with --original-sha256")
			}
			if inspect == nil {
				return errors.New("APK original journal inspection is unavailable")
			}
			review, err := inspect(cmd.Context(), digest)
			if err != nil {
				return err
			}
			if review == nil || review.Schema != "syswarden-apk-removal-recovery-review/v1" || review.OriginalSHA256 != digest || !review.RecoveryRequired || review.MutationAuthorized {
				return errors.New("APK removal inspection returned an invalid recovery boundary")
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(review); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Inspection only. Recovery remains required; preserve the journal and payload. No removal or restoration is authorized.")
			return err
		},
	}
	command.Flags().StringVar(&digest, "original-sha256", "", "Exact lowercase SHA-256 of the independently retained original journal record")
	command.Flags().StringVar(&managerDigest, "manager-candidate-sha256", "", "Exact lowercase SHA-256 of candidate.json in one retained manager-preparation attempt")
	command.Flags().StringVar(&producerDigest, "producer-candidate-sha256", "", "Exact lowercase candidate SHA-256 of retained archival producer debt")
	return command
}

func init() {
	registeredAPKRemovalInspectionCmd = newAPKRemovalInspectionCommandWithProducer(system.InspectAPKRemovalRecovery, system.InspectAPKRemovalManagerPreparation, system.InspectAPKRemovalArchivalProducer)
	registeredAPKPreparationInspection, registeredAPKPreparationRecovery = newAPKPreparationRecoveryCommands(system.InspectAPKPreparationInterruption, system.FinishAPKPreparationInterruption)
	registeredAPKHookDirectoryRelease = newAPKHookDirectoryReleaseCommand(system.ReleaseErasedAPKHookDirectory)
	registeredAPKRemovalInspectionCmd.AddCommand(registeredAPKPreparationInspection, registeredAPKPreparationRecovery, registeredAPKHookDirectoryRelease)
	recoverRemovalCmd.AddCommand(registeredAPKRemovalInspectionCmd)
}

func validAPKRemovalManagerReview(review *system.APKRemovalManagerReview, digest string) bool {
	if review == nil || review.Schema != "syswarden-apk-removal-manager-review/v1" || review.CandidateSHA256 != digest || !review.RecoveryRequired || review.MutationAuthorized || review.RecoveryAuthorized || review.ConsumerExclusion || review.LiveCustody || review.TailIndependentlyAuthenticated || review.OriginalReleaseAuthenticated {
		return false
	}
	if review.CreatedReceipts < 0 || review.CreatedReceipts > 2 || review.AcquiredReceipts < 0 || review.AcquiredReceipts > review.CreatedReceipts || review.CreatedReceipts-review.AcquiredReceipts > 1 {
		return false
	}
	if review.CandidateObserved {
		if review.PackageName != "syswarden" && review.PackageName != "syswarden-base" {
			return false
		}
	} else if review.PackageName != "" {
		return false
	}
	switch review.State {
	case "attempt-directory-only":
		return !review.CandidateObserved && !review.IntentObserved && review.CreatedReceipts == 0 && review.AcquiredReceipts == 0 && !review.OwnerDescriptorClosureRecorded
	case "candidate-only":
		return review.CandidateObserved && !review.IntentObserved && review.CreatedReceipts == 0 && review.AcquiredReceipts == 0 && !review.OwnerDescriptorClosureRecorded
	case "intent-only":
		return review.CandidateObserved && review.IntentObserved && review.CreatedReceipts == 0 && review.AcquiredReceipts == 0 && !review.OwnerDescriptorClosureRecorded
	case "acquisition-recorded":
		return review.CandidateObserved && review.IntentObserved && review.CreatedReceipts > 0 && !review.OwnerDescriptorClosureRecorded
	case "released-retained-recorded":
		return review.CandidateObserved && review.IntentObserved && review.CreatedReceipts > 0 && review.OwnerDescriptorClosureRecorded
	}
	return false
}

func validAPKRemovalProducerReview(r *system.APKRemovalProducerReview, digest string) bool {
	if r == nil || r.Schema != "syswarden-apk-removal-producer-review/v1" || r.CandidateSHA256 != digest || !r.RecoveryRequired || r.TailIndependentlyAuthenticated || r.OriginalReleaseAuthenticated || r.LiveCustody || r.ConsumerExclusion || r.ActionableJournal || r.RecoveryAuthorized || r.MutationAuthorized || r.HookAcknowledgmentAuthorized || (r.PackageName != "syswarden" && r.PackageName != "syswarden-base") {
		return false
	}
	switch r.State {
	case "producer-directory-only":
		return !r.IntentObserved && r.OriginalLeaves == 0 && !r.PayloadObserved && !r.PreparedObserved
	case "intent-only", "original-directory-only":
		return r.IntentObserved && r.OriginalLeaves == 0 && !r.PayloadObserved && !r.PreparedObserved
	case "original-prefix":
		return r.IntentObserved && r.OriginalLeaves >= 1 && r.OriginalLeaves <= 8 && !r.PayloadObserved && !r.PreparedObserved
	case "original-retained":
		return r.IntentObserved && r.OriginalLeaves == 8 && r.PayloadObserved && !r.PreparedObserved
	case "prepared-recorded":
		return r.IntentObserved && r.OriginalLeaves == 8 && r.PayloadObserved && r.PreparedObserved
	}
	return false
}
