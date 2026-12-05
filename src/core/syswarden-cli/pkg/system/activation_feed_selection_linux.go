//go:build linux

package system

import (
	"context"
	"errors"

	"syswarden-cli/pkg/cronstate"
)

func activationFeedSelectionReady(state activationHostState, selected bool) error {
	if !selected && state.Cron.LegacyFeedCount != 0 {
		return errors.New("legacy feed refresh remains scheduled without a selected source; explicit recovery is required")
	}
	return nil
}

// CaptureActivationHostWithSelectedFeeds binds the existing host/kernel evidence
// only after that same observed cron state admits the selected feed policy.
// Selection is already bound by the complete TOML policy digest. No host wire
// field or historical observation encoding changes.
func CaptureActivationHostWithSelectedFeeds(ctx context.Context, backend string, selected, ha bool, nft func(context.Context) (string, error)) (*ActivationHostObservation, error) {
	return captureSelectedActivationHostWithNFT(ctx, func(check context.Context) (activationHostState, error) {
		return observeActivationHost(check, backend, ha)
	}, nft, selected)
}

func captureSelectedActivationHostWithNFT(ctx context.Context, observe func(context.Context) (activationHostState, error), nft func(context.Context) (string, error), selected bool) (*ActivationHostObservation, error) {
	if observe == nil {
		return nil, errors.New("activation host observer is unavailable")
	}
	return captureActivationHostWithNFT(ctx, func(check context.Context) (activationHostState, error) {
		state, err := observe(check)
		if err != nil {
			return activationHostState{}, err
		}
		if err := activationFeedSelectionReady(state, selected); err != nil {
			return activationHostState{}, err
		}
		return state, nil
	}, nft)
}

// PreflightActivationFeedSelection prevents an exact approved reload from
// reaching lifecycle recovery with a known legacy-feed selection mismatch.
// It uses the existing command-free cron evidence path and creates no new
// approval, scheduling state or recovery authority. Selected historical feeds
// retain their existing operational reload behavior.
func PreflightActivationFeedSelection(ctx context.Context, backend string, selected, ha bool) error {
	return preflightActivationFeedSelectionWith(ctx, selected, func(check context.Context) (cronstate.Inspection, error) {
		return observeActivationFeedCron(check, backend, ha)
	})
}

func preflightActivationFeedSelectionWith(ctx context.Context, selected bool, observe func(context.Context) (cronstate.Inspection, error)) error {
	if ctx == nil || observe == nil {
		return errors.New("activation feed selection observer is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if selected {
		return nil
	}
	state, err := observe(ctx)
	if err != nil {
		return err
	}
	if err := activationFeedSelectionReady(activationHostState{Cron: state}, false); err != nil {
		return err
	}
	return ctx.Err()
}
