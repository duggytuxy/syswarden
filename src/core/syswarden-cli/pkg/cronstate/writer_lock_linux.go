//go:build linux

package cronstate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
	"syswarden-cli/internal/changeguard"
)

const WriterLockRelativePath = "usr/lib/syswarden/cron-writer.lock"
const WriterLockContent = "syswarden-cron-writer-lock/v1\n"

// WriterLease serializes scheduling using an inert, private package asset.
// Native replacement must retain the source lease and its independent durable
// lifecycle barrier through replacement. Revalidation alone cannot exclude a
// writer using a newly installed inode.
type WriterLease struct {
	directory         openedDirectory
	options           Options
	file              *os.File
	events            *changeguard.Guard
	identity          fileIdentity
	modified, changed syscall.Timespec
	closed            bool
}

// AcquireWriterLease never creates, repairs or rewrites a lock. Missing assets
// remain distinguishable for independently authorized historical migrations.
func AcquireWriterLease(root string, uid, gid int) (*WriterLease, error) {
	lease, err := AcquireWriterLeaseRetainingFailure(root, uid, gid)
	if err != nil {
		return nil, errors.Join(err, lease.Close())
	}
	return lease, nil
}

// AcquireWriterLeaseRetainingFailure retains the actual acquired flock after a
// post-acquisition validation failure. A non-nil return must be kept until the
// caller's native family is reaped, even when err is non-nil. Earlier failures
// still close all descriptors. This grants no lifecycle mutation authority.
func AcquireWriterLeaseRetainingFailure(root string, uid, gid int) (retained *WriterLease, result error) {
	options := normalizeOptions(DefaultOptions(func() (string, bool, error) { return "", false, nil }))
	options.RootPath = root
	options.DirectoryPath = filepath.Dir(WriterLockRelativePath)
	options.DirectoryOwnerUID, options.FileOwnerUID = uid, uid
	options.DirectoryOwnerGID, options.FileOwnerGID = gid, gid
	if err := validateOptions(options); err != nil {
		return nil, err
	}
	lease := &WriterLease{options: options}
	acquired := false
	defer func() {
		if result != nil {
			if acquired {
				retained = lease
			} else {
				result = errors.Join(result, lease.Close())
			}
		}
	}()
	var err error
	lease.directory, err = openProtectedDirectory(options)
	if err != nil {
		return nil, fmt.Errorf("open private scheduling lock ancestry: %w", err)
	}
	name := filepath.Base(WriterLockRelativePath)
	identity, content, present, err := inspectFile(lease.directory.root, name, uid, gid, 0600)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, fmt.Errorf("private scheduling lock is absent: %w", os.ErrNotExist)
	}
	if string(content) != WriterLockContent {
		return nil, errors.New("private scheduling lock content is not the installed contract")
	}
	lease.identity = identity
	lease.file, err = lease.directory.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	lease.events, err = changeguard.New()
	if err != nil {
		return nil, err
	}
	if err := lease.events.Watch(lease.file, unix.IN_MODIFY|unix.IN_ATTRIB|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF); err != nil {
		return nil, err
	}
	info, err := lease.file.Stat()
	if err != nil {
		return nil, err
	}
	stat, err := unixStat(info)
	if err != nil {
		return nil, err
	}
	if uint64(stat.Dev) != identity.device || stat.Ino != identity.inode {
		return nil, errors.New("private scheduling lock changed while opening")
	}
	lease.modified, lease.changed = stat.Mtim, stat.Ctim
	if err = syscall.Flock(int(lease.file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, fmt.Errorf("private scheduling writer is busy: %w", err)
	}
	acquired = true
	if err = lease.Validate(); err != nil {
		return nil, err
	}
	return lease, nil
}

func (lease *WriterLease) Validate() error {
	if lease == nil || lease.closed || lease.file == nil {
		return errors.New("private scheduling lease is unavailable")
	}
	if err := reattestDirectoryPath(lease.options, lease.directory.identity); err != nil {
		return err
	}
	name := filepath.Base(WriterLockRelativePath)
	identity, content, present, err := inspectFile(lease.directory.root, name, lease.options.FileOwnerUID, lease.options.FileOwnerGID, 0600)
	if err != nil {
		return err
	}
	if !present || string(content) != WriterLockContent || !sameFileIdentity(identity, lease.identity) {
		return errors.New("private scheduling lock changed during ownership")
	}
	info, err := lease.file.Stat()
	if err != nil {
		return err
	}
	stat, err := unixStat(info)
	if err != nil {
		return err
	}
	if uint64(stat.Dev) != identity.device || stat.Ino != identity.inode || stat.Nlink != 1 || stat.Mtim != lease.modified || stat.Ctim != lease.changed || lease.events.Check() != nil {
		return errors.New("held scheduling lock identity or metadata changed")
	}
	return nil
}

func (lease *WriterLease) Close() error {
	if lease == nil || lease.closed {
		return nil
	}
	lease.closed = true
	result := lease.events.Close()
	lease.events = nil
	if lease.file != nil {
		result = errors.Join(result, syscall.Flock(int(lease.file.Fd()), syscall.LOCK_UN), lease.file.Close())
	}
	if lease.directory.root != nil {
		result = errors.Join(result, lease.directory.root.Close())
	}
	return result
}

type cronWriterHandle struct {
	*os.File
	lease *WriterLease
}

func lockDirectory(directory *os.Root, options Options) (_ *cronWriterHandle, result error) {
	lease, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, lease.Close())
		}
	}()
	file, err := directory.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return &cronWriterHandle{File: file, lease: lease}, nil
}

func unlockDirectory(handle *cronWriterHandle) {
	_ = handle.File.Close()
	_ = handle.lease.Close()
}
