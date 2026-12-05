//go:build linux

package system

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var errSubmittedDescriptorRange = errors.New("fresh Debian installation requires an inherited archive descriptor of at least 3")

// InstallSubmittedNativeDEB installs a fresh package from the caller's sealed
// descriptor. The signed bundle also supplies the retained installation origin.
func InstallSubmittedNativeDEB(ctx context.Context, bundle, version, name string, descriptor int32) (result error) {
	if descriptor < 3 {
		return errSubmittedDescriptorRange
	}
	ctx, cancel, err := nativeUpdateContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	held, err := duplicateSubmittedDEB(descriptor)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, held.Close()) }()
	spec, inventory, err := openDEBInstallBundle(ctx, bundle, name, version, nil)
	if err != nil {
		return err
	}
	if _, err := identifySubmittedDEB(ctx, held, spec); err != nil {
		return err
	}
	return enrollNativeDEBOrigin(ctx, bundle, name, spec, inventory, held)
}

// Own the open file description independently of the caller's descriptor slot.
// CLOEXEC keeps dpkg's fd 3 reserved for the existing credentialed hook socket.
func duplicateSubmittedDEB(descriptor int32) (*os.File, error) {
	if descriptor < 3 {
		return nil, errSubmittedDescriptorRange
	}
	fd, err := unix.FcntlInt(uintptr(descriptor), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, errors.Join(errors.New("cannot retain the submitted Debian archive"), err)
	}
	return os.NewFile(uintptr(fd), "verified Debian install submission"), nil
}
