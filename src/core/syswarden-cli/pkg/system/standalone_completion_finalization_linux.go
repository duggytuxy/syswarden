//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

const standaloneTerminalAttribute = "user.syswarden.uninstall-finalizing-v1"

type standaloneTerminalSeal struct {
	Receipt                string
	Barrier, Parent, State config.APKHookFileGeneration
}

// StandaloneFinalizationPending selects the terminal command route before
// ordinary startup can recreate a runtime lock or normalize configuration.
// The finalizer authenticates the marker independently before using it.
func StandaloneFinalizationPending() (bool, error) {
	return uninstallAuthorityPathExists(RemovalFinalizingPath)
}

// ResumeStandaloneFinalization runs before any attempt to create active state.
// A declared external marker without its terminal authorization cannot be adopted.
func ResumeStandaloneFinalization(ctx context.Context, observe func() (config.LegacyCompletionDecision, error)) (bool, error) {
	pending, err := StandaloneFinalizationPending()
	if err != nil {
		return true, err
	}
	if !pending {
		return false, nil
	}
	present, err := config.StandaloneCompletionAttributePresent(RemovalFinalizingPath)
	if err != nil {
		return true, err
	}
	if !present {
		// A terminal barrier with a missing receipt must never be treated as
		// a fresh install and gain new active state during an uninstall retry.
		return true, errors.New("finalizing removal barrier has no standalone receipt; preserve the marker for verified recovery")
	}
	return true, finishStandaloneTerminal(ctx, true, observe)
}

func finishStandaloneTerminal(ctx context.Context, resume bool, observe func() (config.LegacyCompletionDecision, error)) error {
	paths := []string{"/opt/syswarden", "/usr/local/bin/syswarden", "/usr/local/bin/syswarden-tui"}
	verify := func(file *os.File, check func() error) (string, error) {
		original, err := config.StandaloneCompletionReceiptDigest(file)
		if err != nil {
			return "", err
		}
		guard := func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := PreflightStandaloneUninstall(); err != nil {
				return err
			}
			return check()
		}
		err = inspectHistoricalHostRemoval(true, func() error {
			decision, err := config.StandaloneCompletionOnBarrier(ctx, file, false, observe, guard)
			if err != nil || decision == nil {
				return errors.Join(errors.New("original applied standalone decision required for finalization"), err)
			}
			return nil
		})
		if err != nil {
			return "", err
		}
		actual, err := config.StandaloneCompletionReceiptDigest(file)
		if err != nil || actual != original {
			return "", errors.Join(errors.New("standalone receipt changed during finalization"), err)
		}
		return actual, nil
	}
	return finalizeStandaloneTerminalAt(RemovalTombstonePath, 0, 0, paths, resume, verify, config.ObserveAPKHookFileGeneration, func(string) {})
}

func finalizeStandaloneTerminalAt(active string, uid, gid uint32, executables []string, resume bool,
	verify func(*os.File, func() error) (string, error), generation func(*os.File) (config.APKHookFileGeneration, error), fault func(string)) (result error) {
	if err := verifyRemovalExecutablesAbsent(executables); err != nil {
		return err
	}
	statePath := filepath.Dir(active)
	parentPath := filepath.Dir(statePath)
	parent, err := openExistingPinnedServiceDirectory(parentPath)
	if err != nil {
		return err
	}
	defer parent.close()
	state, err := openExistingPinnedServiceDirectory(statePath)
	if err != nil && !(resume && errors.Is(err, os.ErrNotExist)) {
		return err
	}
	if state != nil {
		defer state.close()
	}
	// Hold the original descriptor through the rename, every final check and unlink.
	// The local path can never authenticate a replacement merely by matching bytes.
	external := resume
	location := func() (*pinnedServiceDirectory, string, string) {
		if external {
			return parent, removalFinalizingName, active
		}
		return state, removalTombstoneName, removalFinalizingPathFor(active)
	}
	directory, name, _ := location()
	fd, err := unix.Openat(directory.fd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	held, err := file.Stat()
	if err != nil {
		return err
	}
	stateGone := state == nil
	check := func() error {
		directory, name, other := location()
		if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(errors.New("both standalone barrier locations must not be occupied"), err)
		}
		if err := attestRetainedDirectoryParent(parentPath, parent, false); err != nil {
			return err
		}
		if stateGone {
			if _, err := parent.root.Lstat(filepath.Base(statePath)); !errors.Is(err, os.ErrNotExist) {
				return errors.Join(errors.New("standalone state directory reappeared"), err)
			}
		} else {
			if err := attestRetainedDirectoryParent(statePath, state, false); err != nil {
				return err
			}
			entries, err := readBoundedRemovalDirectory(state)
			if err != nil {
				return err
			}
			if (external && len(entries) != 0) || (!external && (len(entries) != 1 || entries[0].Name() != removalTombstoneName)) {
				return errors.New("standalone removal state still has residual entries")
			}
		}
		info, err := attestExactRemovalRecord(directory, name, RemovalTombstoneRecord, uid, gid)
		if err != nil || !os.SameFile(held, info) {
			return errors.Join(errors.New("terminal standalone barrier was replaced"), err)
		}
		direct, err := unix.Openat2(unix.AT_FDCWD, filepath.Join(directory.root.Name(), name), &unix.OpenHow{
			Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return err
		}
		current := os.NewFile(uintptr(direct), name)
		named, statErr := current.Stat()
		if err := errors.Join(statErr, current.Close()); err != nil || !os.SameFile(held, named) {
			return errors.Join(errors.New("original standalone marker lost its direct path"), err)
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	receipt, err := verify(file, check)
	if err != nil {
		return err
	}
	original := standaloneTerminalSeal{Receipt: receipt}
	if original.Barrier, err = generation(file); err != nil {
		return err
	}
	if original.Parent, err = generation(parent.file); err != nil {
		return err
	}
	sealed, err := readDebPreparedXattr[standaloneTerminalSeal](file, standaloneTerminalAttribute)
	if err != nil {
		return err
	}
	if !stateGone {
		if original.State, err = generation(state.file); err != nil {
			return err
		}
	} else if sealed != nil {
		original.State = sealed.State
	}
	if sealed == nil {
		if resume {
			return errors.New("original standalone barrier lacks its terminal seal")
		}
		if err := writeDebPreparedXattr(file, standaloneTerminalAttribute, original); err != nil {
			return err
		}
	} else if *sealed != original {
		return errors.New("standalone terminal seal differs from its original source or directory")
	}
	if err := file.Sync(); err != nil {
		return err
	}
	authorized := func() error {
		if err := verifyRemovalExecutablesAbsent(executables); err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
		actual, err := verify(file, check)
		if err != nil || actual != original.Receipt {
			return errors.Join(errors.New("standalone finalization authority changed"), err)
		}
		witness, err := readDebPreparedXattr[standaloneTerminalSeal](file, standaloneTerminalAttribute)
		if err != nil || witness == nil || *witness != original {
			return errors.Join(errors.New("original standalone terminal seal changed"), err)
		}
		return check()
	}
	if !external {
		fault("before-rename")
		if err := authorized(); err != nil {
			return err
		}
		if err := unix.Renameat2(state.fd, removalTombstoneName, parent.fd, removalFinalizingName, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
		external = true
		fault("after-rename")
	}
	if err := authorized(); err != nil {
		return err
	}
	if err := parent.sync(); err != nil {
		return err
	}
	if !stateGone {
		if err := state.sync(); err != nil {
			return err
		}
		fault("before-state-removal")
		if err := authorized(); err != nil {
			return err
		}
		if err := unix.Unlinkat(parent.fd, filepath.Base(statePath), unix.AT_REMOVEDIR); err != nil {
			return err
		}
		stateGone = true
		if err := parent.sync(); err != nil {
			return err
		}
		fault("after-state-removal")
	}
	fault("before-marker-removal")
	if err := authorized(); err != nil {
		return err
	}
	if err := unix.Unlinkat(parent.fd, removalFinalizingName, 0); err != nil {
		return err
	}
	// Check the held original was actually unlinked. Never mint a substitute
	// barrier or receipt if final synchronization or verification fails.
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Nlink != 0 {
		return errors.New("original standalone terminal marker was not unlinked")
	}
	if err := parent.sync(); err != nil {
		return err
	}
	if _, err := parent.root.Lstat(removalFinalizingName); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("standalone finalizing marker is still present"), err)
	}
	return nil
}
