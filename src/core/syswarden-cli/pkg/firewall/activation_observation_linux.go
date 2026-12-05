//go:build linux

package firewall

import (
	"context"
	"errors"
)

// ObserveActivationNFT binds a complete read-only nftables observation to an
// activation review. Unlike inactive migration, existing product tables may be
// present. Their names confer no ownership or mutation rights. Only packet and
// byte counters and tool metadata are excluded from the fingerprint. Dynamic
// membership, expiry, quota state or any other change requires a new review.
// This is neither legacy-backend evidence nor a planned/accepted kernel diff.
func ObserveActivationNFT(ctx context.Context) (string, error) {
	return observeActivationNFTWith(ctx, newExecNFTCommandRunnerAt)
}

func observeActivationNFTWith(ctx context.Context, factory func(string) (nftCommandRunner, error)) (string, error) {
	if ctx == nil || factory == nil {
		return "", errors.New("activation nftables observer is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	runner, err := factory("/usr/sbin/nft")
	if err != nil {
		return "", err
	}
	return observeNFTPreservationWith(ctx, runner, activationNFTPreservation)
}
