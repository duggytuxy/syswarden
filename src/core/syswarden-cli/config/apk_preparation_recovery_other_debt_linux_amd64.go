//go:build linux && amd64

package config

import "context"

// VerifyAPKPreparationRecoveryOtherDebt keeps every independent native debt
// check while the dedicated recovery reader validates the selected preparation.
func VerifyAPKPreparationRecoveryOtherDebt(ctx context.Context) error {
	if err := verifyAPKRemovalDebtAt(ctx, "/", 0, 0); err != nil {
		return err
	}
	if err := verifyAPKUpdateDebtAt(ctx, "/", 0, 0); err != nil {
		return err
	}
	return verifyOtherNativeDebt(ctx)
}
