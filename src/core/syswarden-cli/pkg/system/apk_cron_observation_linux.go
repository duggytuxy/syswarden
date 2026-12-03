//go:build linux

package system

import (
	"context"
	"errors"
	"syswarden-cli/pkg/cronstate"
)

// This context value is private to one actual preservation owner. It carries a
// live typed lease, never an ambient flag or authority reconstructed from disk.
type apkCronObservationKey struct{}

func (lease *apkCronWriterPolicyLease) observationLease() (*cronstate.WriterLease, error) {
	if lease == nil {
		return nil, errors.New("APK scheduling observation owner is unavailable")
	}
	custody := lease.cron
	if lease.historical != nil {
		custody = lease.historical.cron
	}
	if custody == nil {
		return nil, errors.New("APK scheduling observation has no retained writer custody")
	}
	current := custody.source
	if custody.candidate != nil {
		current = custody.candidate
	}
	held, ok := current.(*cronstate.WriterLease)
	if !ok || held == nil {
		return nil, errors.New("APK scheduling observation has no live installed writer lease")
	}
	if err := held.Validate(); err != nil {
		return nil, err
	}
	return held, nil
}

func (owner *apkInactiveCustody) cronObservationContext(ctx context.Context, lease *apkCronWriterPolicyLease) (context.Context, *cronstate.WriterLease, error) {
	if ctx == nil || owner == nil || owner.closed || owner.lease != lease {
		return nil, nil, errors.New("APK scheduling observation lost its original live preservation owner")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if prior := ctx.Value(apkCronObservationKey{}); prior != nil && prior != lease {
		return nil, nil, errors.New("APK scheduling observation belongs to another preservation owner")
	}
	held, err := lease.observationLease()
	if err != nil {
		return nil, nil, err
	}
	return context.WithValue(ctx, apkCronObservationKey{}, lease), held, nil
}

func (owner *apkInactiveCustody) attestCronObservation(lease *apkCronWriterPolicyLease, held *cronstate.WriterLease) error {
	if owner == nil || owner.closed || owner.lease != lease {
		return errors.New("APK scheduling observation owner closed or changed")
	}
	current, err := lease.observationLease()
	if err != nil || current != held {
		return errors.Join(errors.New("APK scheduling observation writer changed"), err)
	}
	return nil
}

func (owner *apkInactiveCustody) withCronObservationCheck(lease *apkCronWriterPolicyLease, check func(context.Context) error) func(context.Context) error {
	if check == nil {
		return nil
	}
	return func(ctx context.Context) error {
		bound, held, err := owner.cronObservationContext(ctx, lease)
		if err != nil {
			return err
		}
		return errors.Join(check(bound), owner.attestCronObservation(lease, held), ctx.Err())
	}
}

// Bind prepared and independent host observations to the owner's existing
// serialization. Leases without scheduling custody keep their original path.
func (owner *apkInactiveCustody) withCronObservation(observe func(context.Context) (nativeActivationPolicyObservation, error)) func(context.Context) (nativeActivationPolicyObservation, error) {
	if owner == nil || !owner.original.RuntimePolicy.activePreservation() {
		return observe
	}
	lease, ok := owner.lease.(*apkCronWriterPolicyLease)
	if !ok {
		return observe
	}
	return func(ctx context.Context) (nativeActivationPolicyObservation, error) {
		empty := nativeActivationPolicyObservation{}
		if observe == nil {
			return empty, errors.New("APK scheduling policy observer is unavailable")
		}
		bound, held, err := owner.cronObservationContext(ctx, lease)
		if err != nil {
			return empty, err
		}
		observed, err := observe(bound)
		if err := errors.Join(err, owner.attestCronObservation(lease, held), ctx.Err()); err != nil {
			return empty, err
		}
		// Returned policy callbacks are invoked later with the caller's plain
		// context. Each invocation must reconstruct only this same live borrowing.
		observed.revalidate = owner.withCronObservationCheck(lease, observed.revalidate)
		observed.verifyPolicy = owner.withCronObservationCheck(lease, observed.verifyPolicy)
		return observed, nil
	}
}

// The retained activation was captured before this owner acquired serialization.
// Preserve its effect and runtime capabilities while borrowing this same live
// owner for retained revalidation. Candidate verification remains delegated:
// post-upgrade checks precede the existing candidate writer custody handoff.
// This interface has no resource-close authority.
type apkCronObservedActivation struct {
	apkTransitionActivation
	revalidate func(context.Context) error
}

func (activation *apkCronObservedActivation) Revalidate(ctx context.Context) error {
	return activation.revalidate(ctx)
}

func (owner *apkInactiveCustody) withCronActivation(activation apkTransitionActivation) apkTransitionActivation {
	if owner == nil || !owner.original.RuntimePolicy.activePreservation() || !apkExecutionValuePresent(activation) {
		return activation
	}
	lease, ok := owner.lease.(*apkCronWriterPolicyLease)
	if !ok {
		return activation
	}
	return &apkCronObservedActivation{
		apkTransitionActivation: activation,
		revalidate:              owner.withCronObservationCheck(lease, activation.Revalidate),
	}
}
