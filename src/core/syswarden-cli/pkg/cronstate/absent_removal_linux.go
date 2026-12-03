//go:build linux

package cronstate

import (
	"errors"
	"fmt"
	"os"
)

// VerifyAbsentForRemoval only verifies an already empty scheduling store when
// package-owned writer custody has already been retired. The caller must prove
// a durable removal barrier and stopped product mutators through its callback.
// It never recovers or deletes any artifact without the private writer lease.
func VerifyAbsentForRemoval(options Options) error {
	return verifyEmptySchedulingForRemoval(options, func() error {
		lease, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
		if lease != nil {
			return errors.Join(errors.New("private scheduling lock still exists"), lease.Close())
		}
		if !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("private scheduling lock is not positively absent"), err)
		}
		return nil
	})
}

// VerifyEmptyForRemoval proves that scheduling is empty while this exact writer
// lease remains held. It neither reacquires nor releases the lock. Standalone
// retirement must separately prove positive lock absence after its exact unlink.
func (lease *WriterLease) VerifyEmptyForRemoval(options Options) error {
	if lease == nil || lease.closed || options.RootPath != lease.options.RootPath ||
		options.FileOwnerUID != lease.options.FileOwnerUID || options.FileOwnerGID != lease.options.FileOwnerGID ||
		options.DirectoryOwnerUID != lease.options.DirectoryOwnerUID || options.DirectoryOwnerGID != lease.options.DirectoryOwnerGID {
		return errors.New("scheduling removal requires the exact retained writer lease and filesystem owner")
	}
	return verifyEmptySchedulingForRemoval(options, lease.Validate)
}

func verifyEmptySchedulingForRemoval(options Options, authority func() error) error {
	options = normalizeOptions(options)
	if err := validateOptions(options); err != nil {
		return err
	}
	if options.RevalidateLifecycle == nil || authority == nil {
		return errors.New("empty scheduling verification requires a positive removal witness")
	}
	check := func() error {
		if err := options.RevalidateLifecycle(); err != nil {
			return err
		}
		return authority()
	}
	if err := check(); err != nil {
		return err
	}
	directory, err := openProtectedDirectory(options)
	if err != nil {
		return err
	}
	defer directory.root.Close()
	legacy, err := readLegacy(options.ReadRootCrontab)
	if err != nil {
		return err
	}
	if legacy.feedCount != 0 || legacy.haCount != 0 {
		return errors.New("historical product scheduling remains before writer retirement")
	}
	entriesAbsent := func() error {
		for _, name := range []string{options.FileName, pendingFileName, retiredFileName, transactionFileName, transactionRetired, commitFileName, commitRetired} {
			if _, err := directory.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return errors.Join(fmt.Errorf("owned or ambiguous scheduling artifact %s remains during writer retirement", name), err)
			}
		}
		return nil
	}
	if err := entriesAbsent(); err != nil {
		return err
	}
	if err = reattestLegacy(options, legacy); err != nil {
		return err
	}
	if err = reattestDirectoryPath(options, directory.identity); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	// A lifecycle callback must not hide a new schedule or exchanged parent.
	// Recheck store and retained lock custody after that external boundary.
	if err := reattestLegacy(options, legacy); err != nil {
		return err
	}
	if err := reattestDirectoryPath(options, directory.identity); err != nil {
		return err
	}
	if err := entriesAbsent(); err != nil {
		return err
	}
	return authority()
}
