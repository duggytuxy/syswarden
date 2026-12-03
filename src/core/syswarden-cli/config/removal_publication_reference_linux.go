//go:build linux

package config

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// DuplicateRemovalReference transfers one close-only reference to this actual
// original flock description. It never opens the pathname or acquires a lock.
// The caller must retain every returned file, including an error return, until
// its actual original family is reaped. The caller must never call LOCK_UN on
// this shared description. This method alone creates no outside-process claim.
func (held *RemovalPublication) DuplicateRemovalReference(ctx context.Context) (*os.File, error) {
	if held == nil || held.owner != held || held.referenceIssued || held.absence == nil || held.absence.borrowed != held || !held.absence.originalBorrow() {
		return nil, errors.New("removal reference requires unused original publication and absence custody")
	}
	if err := held.absence.Revalidate(ctx); err != nil {
		return nil, err
	}
	held.referenceIssued = true
	fd, err := unix.FcntlInt(held.lease.file.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "removal-original-publication-reference")
	if file == nil {
		return nil, errors.Join(errors.New("removal reference descriptor is unavailable"), unix.Close(fd))
	}
	// A later validation failure leaves this original duplicate owned by caller.
	if err := held.absence.Revalidate(ctx); err != nil {
		return file, err
	}
	return file, nil
}
