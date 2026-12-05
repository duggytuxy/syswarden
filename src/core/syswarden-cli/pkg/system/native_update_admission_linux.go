//go:build linux

package system

import (
	"context"
	"errors"

	"syswarden-cli/config"
)

var errNativeUpdateRPMUnavailable = errors.New("native RPM coordination is unavailable until installed-trigger and DNF query effects are independently qualified")

// Archive and observation components do not establish an admitted public route.
// Keep unsupported host effects outside preparation, execution and recovery.
func admitNativeUpdateFormat(format string) error {
	switch format {
	case packageFormatDEB:
		return nil
	case packageFormatRPM:
		return errNativeUpdateRPMUnavailable
	default:
		return errors.New("native update package format is unsupported")
	}
}

func inspectNativeUpdatePreparationSource(ctx context.Context) (string, string, error) {
	if err := config.VerifyNativeUpdateDebt(ctx); err != nil {
		return "", "", err
	}
	return nativeUpdateRegistration(ctx)
}

// Refuse an unsupported source before touching the journal. The first read
// cannot authorize preparation. Repeat the debt and registration checks under
// the original journal lock and require the same admitted package.
func openAdmittedNativeUpdateRoot(ctx context.Context, inspect func(context.Context) (string, string, error), openRoot func(bool) (*pinnedServiceDirectory, error), inspectRPMBase func(context.Context) error) (*pinnedServiceDirectory, string, string, error) {
	name, format, err := inspect(ctx)
	if err == nil && format == packageFormatRPM && name == baseNativePackageName && inspectRPMBase != nil {
		// Even a successful observation can never open the journal. The live
		// transaction and its terminal effects have a separate admission gate.
		return nil, "", "", errors.Join(inspectRPMBase(ctx), errNativeUpdateRPMUnavailable)
	}
	if err == nil {
		err = admitNativeUpdateFormat(format)
	}
	if err != nil {
		return nil, "", "", err
	}
	root, err := openRoot(true)
	if err != nil {
		return nil, "", "", err
	}
	confirmedName, confirmedFormat, err := inspect(ctx)
	if err == nil {
		err = admitNativeUpdateFormat(confirmedFormat)
	}
	if err == nil && (confirmedName != name || confirmedFormat != format) {
		err = errors.New("native update registration changed before acquiring the preparation lock")
	}
	if err != nil {
		return nil, "", "", errors.Join(err, closeAPKExecutionDirectory(root))
	}
	return root, name, format, nil
}
