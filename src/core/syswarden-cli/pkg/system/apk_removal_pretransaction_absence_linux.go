//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"

	"syswarden-cli/config"
)

// This opt-in constructor adds only cooperative approval-publication exclusion.
// Original capture remains provisional until checked again under the real lease.
// Neither that lease nor the four original handles excludes every live consumer.
// Unlike the manager-only constructor, a later error can return a non-nil owner.
// The caller must abort and reap its original family, then CloseAfterReaping,
// even when this function returns an error. Cancellation never releases custody.
func prepareAPKRemovalPretransactionManagerWithActivationAbsence(ctx context.Context, host string, handoff *apkRemovalKeeperHandoff, keeperHandle *os.File, keeper apkNativeProcess, plan apkRemovalBarrierPlan, snapshot *os.File, inputs []apkRemovalRuntimeBinding, original *authenticatedAPKCandidate) (*apkRemovalPretransactionManager, error) {
	if ctx == nil || ctx.Err() != nil || host != "/" {
		return nil, errors.New("APK activation-absence preparation requires the live fixed host and context")
	}
	o, err := prepareAPKRemovalPretransactionManager(ctx, host, handoff, keeperHandle, keeper, plan, snapshot, inputs, original)
	if err != nil {
		return nil, err
	}
	// Actual retained original roles already belong to o. Any failure from
	// this point must return that owner rather than close it behind the caller.
	return o, o.holdActivationAbsent(ctx)
}

func captureAPKRemovalActivationAbsence(ctx context.Context) (*config.ActivationAbsence, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 {
		return nil, errors.New("APK activation-absence custody requires root and a live context")
	}
	policy, err := config.CaptureActivationPolicy(ctx, "/etc/syswarden/config")
	if err != nil {
		return nil, err
	}
	return policy.HoldActivationAbsentRetainingFailure(ctx)
}

// No caller-provided callback, evidence digest or reopened record can stand in
// for this concrete configuration owner. Capture and acquisition are read-only;
// an incomplete policy or existing activation directory remains ineligible.
func (o *apkRemovalPretransactionManager) holdActivationAbsent(ctx context.Context) (result error) {
	if o == nil {
		return errors.New("APK activation-absence preparation is absent")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() {
		if result != nil {
			o.failed = true
		}
	}()
	if o.absenceAttempted || o.absence != nil || o.attempted || o.preparation == nil || o.preparation.host != "/" {
		return errors.New("APK activation-absence acquisition requires an unused fixed-host preparation")
	}
	if err := o.check(ctx); err != nil {
		return err
	}
	o.absenceAttempted = true
	var err error
	o.absence, err = captureAPKRemovalActivationAbsence(ctx)
	if err != nil {
		return err
	}
	// check binds the entire original host/payload and original roles again,
	// with real absence custody checked before and after the hashing sweep.
	// A refusal here deliberately leaves the actual lease retained in o.
	return o.check(ctx)
}
