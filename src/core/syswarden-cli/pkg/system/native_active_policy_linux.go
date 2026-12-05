//go:build linux

package system

import (
	"context"
	"errors"
	"syswarden-cli/config"
)

// An active payload update preserves one previously applied install approval.
// Missing, pending, reload-only or inactive authority is never promoted here.
func captureAPKActivePolicy(ctx context.Context) (_ apkTransitionPolicyBinding, result error) {
	policy, err := config.CaptureActivationPolicy(ctx, "/etc/syswarden/config")
	if err != nil {
		return apkTransitionPolicyBinding{}, err
	}
	approval, err := policy.VerifyApproved(ctx)
	if err != nil {
		return apkTransitionPolicyBinding{}, err
	}
	review := approval.Review()
	if approval == nil || review.Operation != "install" || !review.Applied {
		return apkTransitionPolicyBinding{}, errors.New("active native preservation requires the original successfully applied install approval")
	}
	witness, err := policy.ObserveAppliedInstall(ctx, review.SHA256)
	if err != nil {
		return apkTransitionPolicyBinding{}, err
	}
	defer func() { result = errors.Join(result, witness.Close()) }()
	binding := apkTransitionPolicyBinding{ApprovalSHA256: review.SHA256, PolicySHA256: review.PolicySHA256, HostSHA256: review.HostSHA256, LifecycleMode: apkActivePreservationMode, AppliedWitnessSHA256: witness.SHA256()}
	if !binding.valid() {
		return apkTransitionPolicyBinding{}, errors.New("active native preservation lacks original applied identities")
	}
	return binding, errors.Join(witness.Revalidate(ctx), policy.Revalidate(ctx), approval.Revalidate(ctx))
}

func captureNativeActivePolicy(ctx context.Context, nft func(context.Context) (string, error)) (nativeActivationPolicyObservation, error) {
	policy, err := config.CaptureActivationPolicy(ctx, "/etc/syswarden/config")
	if err != nil {
		return nativeActivationPolicyObservation{}, err
	}
	configuration, err := policy.Configuration(ctx)
	if err != nil {
		return nativeActivationPolicyObservation{}, err
	}
	return captureNativeActivePolicyWith(ctx, captureAPKActivePolicy, func(check context.Context) (*nativeActiveProtection, error) {
		if err := policy.Revalidate(check); err != nil {
			return nil, err
		}
		return observeNativeActiveProtection(check, configuration.FirewallBackend, configuration.HAEnabled, nft)
	})
}

func captureNativeActivePolicyWith(ctx context.Context, policy func(context.Context) (apkTransitionPolicyBinding, error), host func(context.Context) (*nativeActiveProtection, error)) (nativeActivationPolicyObservation, error) {
	empty := nativeActivationPolicyObservation{}
	if ctx == nil || policy == nil || host == nil {
		return empty, errors.New("active native preservation requires complete independent observers")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	original, err := policy(ctx)
	if err != nil {
		return empty, err
	}
	if !original.activePreservation() || !original.valid() {
		return empty, errors.New("active native preservation requires explicit original applied evidence")
	}
	protection, err := host(ctx)
	if err != nil || !protection.valid() {
		return empty, errors.Join(errors.New("active native protection is incomplete"), err)
	}
	// Copy independently supplied values so future callback mutation cannot
	// rebase the retained before-state in memory.
	retained := *protection
	verifyPolicy := func(check context.Context) error {
		if check == nil {
			return errors.New("active policy revalidation requires a context")
		}
		if err := check.Err(); err != nil {
			return err
		}
		current, err := policy(check)
		if err != nil || current != original {
			return errors.Join(errors.New("active original policy or applied identities changed"), err)
		}
		return check.Err()
	}
	verify := func(check context.Context) error {
		if err := verifyPolicy(check); err != nil {
			return err
		}
		current, err := host(check)
		if err != nil {
			return err
		}
		if err := attestNativeActiveProtection(&retained, current, false); err != nil {
			return err
		}
		return verifyPolicy(check)
	}
	reported := retained
	observed := nativeActivationPolicyObservation{binding: original, hostSHA256: retained.HostSHA256, activeProtection: &reported, revalidate: verify, verifyPolicy: verifyPolicy}
	return observed, verify(ctx)
}

func productionActiveNativeBindingServices(nft func(context.Context) (string, error)) nativeActivationBindingServices {
	services := productionNativeActivationBindingServices()
	services.policy = func(ctx context.Context) (nativeActivationPolicyObservation, error) {
		return captureNativeActivePolicy(ctx, nft)
	}
	services.publication = func(ctx context.Context) (NativeActivationCandidate, error) {
		source, _, _, err := observeNativePublicationExclusionSource(ctx, "/")
		return source, err
	}
	return services
}
