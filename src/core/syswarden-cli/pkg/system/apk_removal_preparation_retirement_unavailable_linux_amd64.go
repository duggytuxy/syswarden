//go:build linux && amd64

package system

import (
	"context"
	"errors"
)

type apkRemovalRetirementDisposition uint8

const (
	apkRemovalRetirementNotRequested apkRemovalRetirementDisposition = iota
	apkRemovalRetirementPending
	apkRemovalRetirementDurable
	apkRemovalRetirementAcknowledged
)

var errAPKAbsentImageRetirementUnavailable = errors.New("APK preparation retirement admits only the exact absent-service image scope")

// This gate deliberately precedes approval claim, preparation attachment,
// catalog creation and mode effects. The original supervisor subsequently owns
// exclusive storage creation and exact retirement. Existing catalogs and other
// preparation profiles cannot supply that authority.
func preflightAPKAbsentImageRetirement(ctx context.Context, c *apkRemovalConsumerCustody, scope apkRemovalPreparationScope) error {
	if !apkRemovalImageOnlyPurpose(scope.Purpose) {
		return errAPKAbsentImageRetirementUnavailable
	}
	return validateAPKAbsentImageRetirementFirstEntry(ctx, c, scope)
}
