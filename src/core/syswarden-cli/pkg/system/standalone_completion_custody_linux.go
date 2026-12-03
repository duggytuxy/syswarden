//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"syswarden-cli/config"

	"golang.org/x/sys/unix"
)

// StandaloneRemovalCompletion keeps the original applied decision on this
// removal's durable barrier. It grants no authority to native installations.
func StandaloneRemovalCompletion(ctx context.Context, issue bool, observe func() (config.LegacyCompletionDecision, error)) (_ *config.LegacyCompletionDecision, result error) {
	// The finalizing path is an atomic rename of the same barrier. Read the
	// internal name first so a concurrent rename cannot hide both names.
	internal, err := config.StandaloneCompletionAttributePresent(RemovalTombstonePath)
	if err != nil {
		return nil, err
	}
	final, err := config.StandaloneCompletionAttributePresent(RemovalFinalizingPath)
	if err != nil {
		return nil, err
	}
	if internal && final {
		return nil, errors.New("ambiguous standalone removal barrier locations")
	}
	if !internal && !final && !issue {
		return nil, nil
	}
	path, other := RemovalTombstonePath, RemovalFinalizingPath
	if final {
		if issue {
			return nil, errors.New("original standalone removal has already reached finalization")
		}
		path, other = other, path
	}
	name := filepath.Base(path)
	dir, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.close()
	attest := func() (os.FileInfo, error) { return attestExactRemovalRecord(dir, name, RemovalTombstoneRecord, 0, 0) }
	info, err := attest()
	if err != nil {
		return nil, err
	}
	file, err := dir.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	guard := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := PreflightStandaloneUninstall(); err != nil {
			return err
		}
		if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("another removal barrier location is occupied or unavailable"), err)
		}
		// A descriptor opened through the current full path must refer to the
		// original file, with no symlink in any ancestor or at the last name.
		fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
			Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return err
		}
		direct := os.NewFile(uintptr(fd), name)
		current, statErr := direct.Stat()
		if err := errors.Join(statErr, direct.Close()); err != nil || !os.SameFile(info, current) {
			return errors.Join(errors.New("standalone removal barrier no longer has its original direct path"), err)
		}
		if err := attestRetainedDirectoryParent(filepath.Dir(path), dir, false); err != nil {
			return err
		}
		named, err := attest()
		opened, openErr := file.Stat()
		if err != nil || openErr != nil || !os.SameFile(named, info) || !os.SameFile(opened, info) {
			return errors.Join(errors.New("original standalone removal barrier changed"), err, openErr)
		}
		return nil
	}
	decision, err := config.StandaloneCompletionOnBarrier(ctx, file, issue, observe, guard)
	if err == nil && (internal || final) && decision == nil {
		return nil, errors.New("standalone removal evidence disappeared after inspection")
	}
	return decision, err
}

// RecheckStandaloneRemovalReadiness keeps the original early removal gates on
// retries without publishing another removal barrier.
func RecheckStandaloneRemovalReadiness(ctx context.Context) error {
	if err := refusePendingWireGuardPolicyForRemoval(); err != nil {
		return err
	}
	return withProductRemovalReadiness(ctx, func() error { return RequireRemovalTombstone() })
}

// VerifyStandaloneHistoricalCompletion checks the full inventory and the
// original declared file under current standalone removal authority.
func VerifyStandaloneHistoricalCompletion(ctx context.Context, required bool, observe func() (config.LegacyCompletionDecision, error)) error {
	decision, err := StandaloneRemovalCompletion(ctx, false, observe)
	if err != nil {
		return err
	}
	if decision == nil {
		if required {
			return errors.New("standalone completion evidence is missing from the original removal barrier")
		}
		return AttestHistoricalHostRemovalComplete()
	}
	return inspectHistoricalHostRemoval(true, func() error {
		again, err := StandaloneRemovalCompletion(ctx, false, observe)
		if err != nil || again == nil || *again != *decision {
			return errors.Join(errors.New("standalone completion approval changed during final inventory"), err)
		}
		return nil
	})
}
