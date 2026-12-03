//go:build linux

package system

import (
	"context"
	"errors"
	"syswarden-cli/config"
)

// Active and inactive coordinators use the same exclusive publication owner.
// Their original policy modes and exact witnesses remain disjoint.
func holdAPKActivePolicy(ctx context.Context, expected apkTransitionPolicyBinding) (apkInactiveLease, error) {
	if !expected.valid() || !expected.activePreservation() {
		return nil, errors.New("active APK custody requires an original applied-policy witness")
	}
	observed, err := captureAPKActivePolicy(ctx)
	if err != nil || observed != expected {
		return nil, errors.Join(errors.New("active APK custody differs from original approval"), err)
	}
	policy, err := config.CaptureActivationPolicy(ctx, "/etc/syswarden/config")
	if err != nil {
		return nil, err
	}
	owner, err := policy.HoldAppliedInstall(ctx, expected.ApprovalSHA256)
	if err != nil {
		return nil, err
	}
	if owner.SHA256() != expected.AppliedWitnessSHA256 {
		return nil, errors.Join(errors.New("active APK custody lost original applied identities"), owner.Close())
	}
	observed, err = captureAPKActivePolicy(ctx)
	if err != nil || observed != expected {
		return nil, errors.Join(errors.New("active APK policy changed while taking custody"), err, owner.Close())
	}
	return wrapAPKPolicyCronWriter(ctx, owner)
}

func productionAPKActiveCustodyServices(nft func(context.Context) (string, error)) apkInactiveCustodyServices {
	return apkInactiveCustodyServices{
		historical: inspectAPKHistoricalWriter, hold: holdAPKActivePolicy,
		observe: func(ctx context.Context) (nativeActivationPolicyObservation, error) {
			return captureNativeActivePolicy(ctx, nft)
		},
		source: attestAPKInactiveCoordinator,
		installed: func(ctx context.Context, candidate NativeActivationCandidate) error {
			return candidate.VerifyInstalled(ctx)
		},
	}
}

func openAPKActiveCustody(ctx context.Context, prepared *verifiedPreparedAPKTransition, execution string, services apkInactiveCustodyServices) (*apkInactiveCustody, error) {
	if !validSHA256(execution) {
		return nil, errors.New("active APK custody requires exact separate execution approval")
	}
	owner, err := openAPKPreservationPreparationCustody(ctx, prepared, services, true)
	if err != nil {
		return nil, err
	}
	owner.executionSHA256 = execution
	return owner, nil
}
