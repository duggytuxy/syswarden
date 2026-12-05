//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

func (authority *apkTerminalAuthority) preserveSharedHookDirectory(ctx context.Context, directory *pinnedServiceDirectory) error {
	if authority.plan.HookDirectoryOrigin == nil || authority.plan.SourceExecutableFence != nativeHistoricalExecutionFence || authority.plan.RuntimeActivationPending || !authority.plan.LauncherLineage.Absent || authority.plan.LauncherTransfer != nil || authority.database == nil || !authority.database.held {
		return errors.New("APK shared hook directory preservation requires the original historical terminal and database lock")
	}
	if err := verifyAPKSharedHookDirectoryOrigin(directory, authority.plan.HookDirectoryOrigin); err != nil {
		return err
	}
	_, retirement, err := prepareAPKTerminalGateRetirement(directory, authority.directory, apkTransitionGateName, authority.handoff.Hook, 0755, "terminal-retire-gate.json", writeAPKHookDirectoryRecord)
	if err != nil {
		return err
	}
	_, err = readAPKTransitionBytes(authority.directory, config.APKHookDirectoryMarkerRecord, 4096)
	if errors.Is(err, os.ErrNotExist) {
		gate, err := readAPKNativeHook(directory.root, apkTransitionGateName)
		if err != nil || !reflect.DeepEqual(gate, authority.handoff.Hook) {
			return errors.Join(errors.New("APK marker intent requires the still published original gate"), err)
		}
		file, err := directory.root.OpenFile(apkTransitionGateName, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		info, statErr := file.Stat()
		id, idErr := apkLauncherIdentity(info)
		generation, genErr := config.ObserveAPKHookFileGeneration(file)
		closeErr := file.Close()
		if statErr != nil || idErr != nil || genErr != nil || closeErr != nil || id != gate.Identity {
			return errors.Join(errors.New("APK marker intent lost its original gate descriptor"), statErr, idErr, genErr, closeErr)
		}
		publication := authority.records["native-gate-publication.json"]
		var published apkGatePublicationIntent
		if decodeAPKTransitionJSON(publication, &published) != nil || !matchAPKGatePublication(gate, published.Hook.Birth, published.Hook) ||
			generation.BirthSeconds != published.Hook.Birth.Seconds || generation.BirthNanoseconds != published.Hook.Birth.Nanoseconds {
			return errors.New("APK marker original differs from its approved anonymous publication")
		}
		record := config.APKHookDirectoryMarker{Schema: config.APKHookDirectoryMarkerSchema, ExecutionSHA256: authority.digest,
			ApprovalSHA256: apkTransitionDigest(authority.records["execution-approval.json"]), PublicationSHA256: apkTransitionDigest(publication),
			RetirementSHA256: apkTransitionDigest(retirement), Generation: generation}
		raw, err := apkExecutionJSON(record)
		if err != nil {
			return err
		}
		if err := writeAPKHookDirectoryRecord(authority.directory, config.APKHookDirectoryMarkerRecord, raw); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	guard := func() error {
		if err := authority.database.Revalidate(ctx); err != nil {
			return err
		}
		return verifyAPKSharedHookDirectoryOrigin(directory, authority.plan.HookDirectoryOrigin)
	}
	binding, err := config.ReadAPKHookMarkerBinding(authority.directory.root, authority.digest, authority.database.proposal.Lock.UID, authority.database.proposal.Lock.GID)
	if err != nil {
		return err
	}
	return finishAPKHookDirectoryMarker(ctx, directory, binding, guard, nil)
}

// The active gate is renamed before its mode changes. Even an interruption
// after any individual step leaves the original parent nonempty and never
// exposes a non-executable name in APK's active hook set.
func finishAPKHookDirectoryMarker(ctx context.Context, directory *pinnedServiceDirectory, binding *config.APKHookMarkerBinding, guard func() error, after func(string) error) (result error) {
	if ctx == nil || directory == nil || binding == nil || guard == nil {
		return errors.New("APK hook directory marker custody is unavailable")
	}
	check := func() error { return errors.Join(ctx.Err(), guard()) }
	step := func(name string) error {
		if after != nil {
			if err := after(name); err != nil {
				return err
			}
		}
		return check()
	}
	if err := check(); err != nil {
		return err
	}
	which := ""
	for _, name := range []string{apkTransitionGateName, binding.Quarantine, binding.Name()} {
		_, err := directory.root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if which != "" {
			return errors.New("APK marker has competing named objects")
		}
		which = name
	}
	if which == "" {
		return errors.New("the original APK gate and its marker are absent")
	}
	held, err := binding.Observe(directory.root, which, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, held.Close()) }()
	recheck := func(name string) error {
		if err := check(); err != nil {
			return err
		}
		reopened, err := binding.Observe(directory.root, name, true)
		if err != nil {
			return err
		}
		named, statErr := reopened.Stat()
		original, originalErr := held.Stat()
		closeErr := reopened.Close()
		if statErr != nil || originalErr != nil || closeErr != nil || !os.SameFile(named, original) {
			return errors.Join(errors.New("APK marker no longer names its held original"), statErr, originalErr, closeErr)
		}
		return nil
	}
	if which == binding.Name() {
		return errors.Join(recheck(which), directory.sync())
	}
	if which == apkTransitionGateName {
		// The live public name is eligible only while the full original gate
		// remains executable and byte-identical.
		info, err := held.Stat()
		if err != nil || info.Mode().Perm() != 0755 {
			return errors.Join(errors.New("public APK gate phase is invalid"), err)
		}
		if err := recheck(which); err != nil {
			return err
		}
		if err := unix.Renameat2(directory.fd, which, directory.fd, binding.Quarantine, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
		if err := recheck(binding.Quarantine); err != nil {
			restore := unix.Renameat2(directory.fd, binding.Quarantine, directory.fd, which, unix.RENAME_NOREPLACE)
			return errors.Join(err, restore, directory.sync())
		}
		if err := errors.Join(directory.sync(), step("quarantined")); err != nil {
			return err
		}
	}
	if err := recheck(binding.Quarantine); err != nil {
		return err
	}
	info, err := held.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm() == 0755 {
		if err := held.Chmod(0600); err != nil {
			return err
		}
		if err := errors.Join(held.Sync(), step("non-executable")); err != nil {
			return err
		}
	}
	if err := recheck(binding.Quarantine); err != nil {
		return err
	}
	if info.Size() != 0 {
		// Reopen the held regular inode, never a possibly substituted path.
		writable, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", held.Fd()), os.O_WRONLY|unix.O_CLOEXEC, 0) // #nosec G304 -- The descriptor refers to the exact original gate.
		if err != nil {
			return err
		}
		opened, openErr := writable.Stat()
		original, statErr := held.Stat()
		if openErr != nil || statErr != nil || !os.SameFile(opened, original) {
			return errors.Join(errors.New("APK held marker writer differs"), openErr, statErr, writable.Close())
		}
		if err := recheck(binding.Quarantine); err != nil {
			return errors.Join(err, writable.Close())
		}
		if err := writable.Truncate(0); err != nil {
			return errors.Join(err, writable.Close())
		}
		if err := errors.Join(writable.Sync(), writable.Close(), step("empty")); err != nil {
			return err
		}
	}
	if err := recheck(binding.Quarantine); err != nil {
		return err
	}
	if err := unix.Renameat2(directory.fd, binding.Quarantine, directory.fd, binding.Name(), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := recheck(binding.Name()); err != nil {
		restore := unix.Renameat2(directory.fd, binding.Name(), directory.fd, binding.Quarantine, unix.RENAME_NOREPLACE)
		return errors.Join(err, restore, directory.sync())
	}
	return errors.Join(directory.sync(), step("preserved"))
}

func readAPKObservedMarkerEntry(binding *config.APKHookMarkerBinding, root *os.Root, directoryName, name string) (apkTransitionHostEntry, error) {
	parent, err := root.OpenRoot(directoryName)
	if err != nil {
		return apkTransitionHostEntry{}, err
	}
	file, err := binding.Observe(parent, name, true)
	if err != nil {
		return apkTransitionHostEntry{}, errors.Join(err, parent.Close())
	}
	info, statErr := file.Stat()
	id, idErr := apkLauncherIdentity(info)
	closeErr := errors.Join(file.Close(), parent.Close())
	if statErr != nil || idErr != nil || closeErr != nil {
		return apkTransitionHostEntry{}, errors.Join(statErr, idErr, closeErr)
	}
	entry := apkTransitionHostEntry{Path: name, Identity: id}
	if id.Size != 0 {
		entry.Content = bytes.Clone(binding.Original)
	}
	return entry, nil
}

// Seal complete bytes on an anonymous inode before publishing a recovery phase.
// An interruption leaves either no name or a complete, independently readable record.
func writeAPKHookDirectoryRecord(dir *pinnedServiceDirectory, name string, raw []byte) (result error) {
	return writeBoundedAPKHookDirectoryRecord(dir, name, raw, 16384)
}

func writeBoundedAPKHookDirectoryRecord(dir *pinnedServiceDirectory, name string, raw []byte, limit int) error {
	return publishBoundedHookDirectoryRecord(dir, name, raw, limit, false)
}

// Exclusive publication is used to prove a fresh journal supports the same
// anonymous inode and durable link used by subsequent recovery records.
func publishBoundedHookDirectoryRecord(dir *pinnedServiceDirectory, name string, raw []byte, limit int, exclusive bool) (result error) {
	if dir == nil || !safeAssetName(name) || len(raw) == 0 || len(raw) > limit {
		return errors.New("invalid APK hook directory record")
	}
	check := func() error {
		observed, err := readAPKTransitionBytes(dir, name, int64(len(raw)))
		if err != nil || !bytes.Equal(observed, raw) {
			return errors.Join(errors.New("APK hook directory record conflicts with its exact phase"), err)
		}
		return dir.sync()
	}
	if _, err := dir.root.Lstat(name); err == nil {
		if exclusive {
			return os.ErrExist
		}
		return check()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fd, err := unix.Openat(dir.fd, ".", unix.O_RDWR|unix.O_CLOEXEC|unix.O_TMPFILE, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "apk-hook-directory-record")
	defer func() { result = errors.Join(result, f.Close()) }()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if n, err := f.Write(raw); err != nil || n != len(raw) {
		return errors.Join(io.ErrShortWrite, err)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), dir.fd, name, unix.AT_SYMLINK_FOLLOW)
	if err != nil && (exclusive || !errors.Is(err, os.ErrExist)) {
		return err
	}
	return check()
}
