//go:build linux

package system

import (
	"context"
	"errors"
	"fmt"

	"syswarden-cli/config"
)

type nativeAppliedApprovalCustody interface {
	SHA256() string
	Revalidate(context.Context) error
	Close() error
}

func holdNativeAppliedApproval(ctx context.Context) (nativeAppliedApprovalCustody, error) {
	policy, err := config.CaptureActivationPolicy(ctx, "/etc/syswarden/config")
	if err != nil {
		return nil, err
	}
	approval, err := policy.VerifyApproved(ctx)
	if err != nil {
		return nil, err
	}
	return policy.HoldAppliedInstall(ctx, approval.Review().SHA256)
}

// The active preparation ingress excludes approval replacement and retirement
// while original native effects are captured. It neither dispatches a package
// manager nor grants execution authority; the resulting plan still needs its
// separate review and a qualified active lifecycle coordinator.
func prepareAPKTransitionWithAppliedCustody(ctx context.Context, candidate authenticatedAPKCandidate,
	hold func(context.Context) (nativeAppliedApprovalCustody, error),
	prepare func(context.Context, authenticatedAPKCandidate) error) (result error) {
	if ctx == nil || hold == nil || prepare == nil {
		return errors.New("active APK preparation requires original applied-approval custody")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	owner, err := hold(ctx)
	if apkExecutionValuePresent(owner) {
		defer func() { result = withholdAPKPreparationReviewOnCustodyFailure(result, owner.Close()) }()
	}
	if err != nil {
		return err
	}
	if !apkExecutionValuePresent(owner) || !validSHA256(owner.SHA256()) {
		return errors.New("active APK preparation has no original applied-approval owner")
	}
	original := owner.SHA256()
	check := func() error {
		if err := owner.Revalidate(ctx); err != nil {
			return err
		}
		if owner.SHA256() != original {
			return errors.New("applied-approval custody changed during APK preparation")
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return err
	}
	result = prepare(ctx, candidate)
	result = withholdAPKPreparationReviewOnCustodyFailure(result, check())
	if result == nil {
		return errors.New("active APK preparation returned without an explicit retained review")
	}
	return result
}

func withholdAPKPreparationReviewOnCustodyFailure(result, failure error) error {
	if failure == nil {
		return result
	}
	var review *APKTransitionApprovalRequiredError
	if errors.As(result, &review) {
		// Do not wrap the review type: callers must not expose its plan as a
		// successful preparation after revalidation or resource closure failed.
		return fmt.Errorf("APK preparation material is retained but review is withheld after custody failure: %w", failure)
	}
	return errors.Join(result, failure)
}
