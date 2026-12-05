//go:build linux

package system

import (
	"context"
	"errors"

	"syswarden-cli/config"
)

// VerifyCronWriterLifecycle is rechecked under private writer custody before
// every scheduling mutation. Native coordinators must retain their source
// lease while their independent durable exclusion crosses payload replacement.
func VerifyCronWriterLifecycle() error {
	return verifyCronWriterLifecycle(
		func() error { return config.VerifyNativeUpdateDebt(context.Background()) },
		func() error { return PreflightAPKConfigurationActivation(context.Background()) },
		InspectRemovalTombstone,
	)
}

func verifyCronWriterLifecycle(native, apk func() error, removal func() (bool, error)) error {
	if native == nil || apk == nil || removal == nil {
		return errors.New("scheduling lifecycle observers are unavailable")
	}
	if err := native(); err != nil {
		return err
	}
	if err := apk(); err != nil {
		return err
	}
	present, err := removal()
	if err != nil {
		return err
	}
	if present {
		return errors.New("scheduling cannot change while product removal is incomplete")
	}
	return nil
}

// VerifyCronRemovalLifecycle permits only the separate removal transaction.
// Its tombstone excludes ordinary writers across later package asset erasure.
func VerifyCronRemovalLifecycle() error {
	if err := config.VerifyNativeUpdateDebt(context.Background()); err != nil {
		return err
	}
	return RequireRemovalTombstone()
}
