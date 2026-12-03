package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"syswarden-cli/pkg/system"
)

type rpmRescuePrepareFunc func(context.Context, system.NativeUpdateRequest) (*system.NativeUpdateReview, error)
type rpmRescueVerifyFunc func(context.Context, string, string, string, string) (*system.NativeUpdateReview, error)

func writeRPMRescueReview(cmd *cobra.Command, review *system.NativeUpdateReview, err error) error {
	if err != nil {
		return err
	}
	if !validNativeUpdateReview(review) {
		return errors.New("RPM rescue review lacks its exact SHA-256")
	}
	if _, err := cmd.OutOrStdout().Write(review.Record); err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.ErrOrStderr(), "Review SHA-256:", review.SHA256)
	return err
}

func newNativeRPMRescueCommand(prepareRPM rpmRescuePrepareFunc, verifyRPM rpmRescueVerifyFunc) *cobra.Command {
	group := &cobra.Command{Use: "rpm-rescue", Short: "Review a stopped-target RPM rescue scope", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	var request system.NativeUpdateRequest
	prepare := &cobra.Command{Use: "prepare", Short: "Print an ordinary-boot review of an inactive base RPM upgrade", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := nativeUpdateSelectors(cmd); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if request.SourceBundle == "" || request.CandidateBundle == "" || request.SourceVersion == "" || request.CandidateVersion == "" {
			return errors.New("RPM rescue preparation requires both signed bundles and exact versions")
		}
		request.Mode = "inactive"
		review, err := prepareRPM(cmd.Context(), request)
		return writeRPMRescueReview(cmd, review, err)
	}}
	prepare.Flags().StringVar(&request.SourceBundle, "source-bundle", "", "protected signed bundle for the installed base RPM")
	prepare.Flags().StringVar(&request.SourceVersion, "source-version", "", "exact installed source version")
	prepare.Flags().StringVar(&request.CandidateBundle, "candidate-bundle", "", "protected signed bundle for the candidate base RPM")
	prepare.Flags().StringVar(&request.CandidateVersion, "candidate-version", "", "exact candidate version")

	var reviewPath, approval, sourceBundle, candidateBundle string
	verify := &cobra.Command{Use: "verify-scope", Short: "Check an explicitly approved ordinary review from the mounted rescue target", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := nativeUpdateSelectors(cmd); err != nil {
			return err
		}
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		if reviewPath == "" || !inactiveAPKDigest(approval) || sourceBundle == "" || candidateBundle == "" {
			return errors.New("RPM rescue verification requires the ordinary review, its independently approved SHA-256 and both signed bundles")
		}
		review, err := verifyRPM(cmd.Context(), reviewPath, approval, sourceBundle, candidateBundle)
		return writeRPMRescueReview(cmd, review, err)
	}}
	verify.Flags().StringVar(&reviewPath, "review-file", "", "protected ordinary-boot review")
	verify.Flags().StringVar(&approval, "approve", "", "explicit approval of this machine, package pair and two-reboot scope for verification")
	verify.Flags().StringVar(&sourceBundle, "source-bundle", "", "protected signed source bundle")
	verify.Flags().StringVar(&candidateBundle, "candidate-bundle", "", "protected signed candidate bundle")
	group.AddCommand(prepare, verify)
	return group
}

func newNativeRPMRescueApplyCommand() *cobra.Command {
	var ordinary, ordinarySHA, scopeSHA, source, candidate string
	cmd := &cobra.Command{Use: "apply", Short: "Apply the separately approved RPM change on the controller-held stopped target", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := nativeUpdateSelectors(cmd); err != nil {
			return err
		}
		if ordinary == "" || !inactiveAPKDigest(ordinarySHA) || !inactiveAPKDigest(scopeSHA) || scopeSHA == ordinarySHA || source == "" || candidate == "" {
			return errors.New("stopped RPM apply requires the ordinary review, two separate approvals and both protected bundles")
		}
		result, err := system.ApplyNativeRPMRescue(cmd.Context(), ordinary, ordinarySHA, scopeSHA, source, candidate)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	cmd.Flags().StringVar(&ordinary, "review-file", "", "protected ordinary-boot review")
	cmd.Flags().StringVar(&ordinarySHA, "approve-ordinary", "", "approved ordinary machine, package and reboot review SHA-256")
	cmd.Flags().StringVar(&scopeSHA, "approve-execution", "", "separately approved stopped-scope SHA-256 for execution")
	cmd.Flags().StringVar(&source, "source-bundle", "", "protected signed source bundle")
	cmd.Flags().StringVar(&candidate, "candidate-bundle", "", "protected signed candidate bundle")
	return cmd
}

func newNativeRPMRescueReturnCommand(nft func(context.Context) (string, error)) *cobra.Command {
	var review, ordinary, execution, pending string
	var record bool
	cmd := &cobra.Command{Use: "verify-return", Short: "Verify the cold RPM return against the original controller and pending receipt", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := nativeUpdateSelectors(cmd); err != nil {
			return err
		}
		if review == "" || !inactiveAPKDigest(ordinary) || !inactiveAPKDigest(execution) || !inactiveAPKDigest(pending) {
			return errors.New("cold RPM verification requires the original review and the retained execution and pending digests")
		}
		verify := system.VerifyNativeRPMRescueReturn
		if record {
			verify = system.FinalizeNativeRPMRescueReturn
		}
		value, err := verify(cmd.Context(), review, ordinary, execution, pending, nft)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(value)
	}}
	cmd.Flags().StringVar(&review, "review-file", "", "protected ordinary-boot review")
	cmd.Flags().StringVar(&ordinary, "approve-ordinary", "", "approved ordinary machine, package and reboot review SHA-256")
	cmd.Flags().StringVar(&execution, "execution", "", "retained stopped RPM execution SHA-256")
	cmd.Flags().StringVar(&pending, "pending-sha256", "", "independently retained stopped RPM receipt SHA-256")
	cmd.Flags().BoolVar(&record, "record-closure", false, "Record the verified cold return and close this exact stopped RPM transaction")
	return cmd
}
