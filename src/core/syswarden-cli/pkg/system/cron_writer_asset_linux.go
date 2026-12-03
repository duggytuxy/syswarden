//go:build linux

package system

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"syswarden-cli/pkg/cronstate"

	"golang.org/x/sys/unix"
)

// PrepareInstallationCronWriterAsset reviews a missing standalone asset.
// A matching approval publishes only the asset. Native packages supply it.
func PrepareInstallationCronWriterAsset(approved string) (bool, error) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		return false, errors.New("scheduling asset installation requires root")
	}
	guard := func() error {
		if err := VerifyCronWriterLifecycle(); err != nil {
			return err
		}
		claims, err := inspectNativeProductRegistrations(hostFirewallExecutor(), uninstallAuthorityPathExists)
		if err != nil {
			return fmt.Errorf("cannot establish native ownership before inert asset installation: %w", err)
		}
		if len(claims) != 0 {
			return errors.New("a registered native package must supply its authenticated scheduling asset; an unowned replacement is refused")
		}
		return nil
	}
	return prepareCronWriterAsset("/", guard, approved)
}

func openCronWriterAssetParent(root string) (_ *os.Root, result error) {
	host, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, host.Close()) }()
	for _, path := range []string{".", "usr", "usr/lib", "usr/lib/syswarden"} {
		info, err := host.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || !serviceFileOwnedByCurrentUser(info) {
			return nil, fmt.Errorf("unsafe scheduling asset ancestry: %s", path)
		}
	}
	parent, err := host.OpenRoot("usr/lib/syswarden")
	if err != nil {
		return nil, err
	}
	opened, err := parent.Stat(".")
	named, nameErr := host.Lstat("usr/lib/syswarden")
	if err != nil || nameErr != nil || !os.SameFile(opened, named) {
		_ = parent.Close()
		return nil, errors.New("scheduling asset ancestry changed while opening")
	}
	return parent, nil
}

// Recheck the independently opened mutation parent after every external guard.
// A lease naming the original directory cannot authorize mutation through a
// different descriptor opened during a temporary replacement of that path.
func revalidateCronWriterAssetParent(root string, retained *os.Root) (result error) {
	if retained == nil {
		return errors.New("scheduling asset mutation parent is unavailable")
	}
	current, err := openCronWriterAssetParent(root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, current.Close()) }()
	opened, err := retained.Stat(".")
	named, nameErr := current.Stat(".")
	if err != nil || nameErr != nil || !os.SameFile(opened, named) {
		return errors.Join(errors.New("scheduling asset mutation parent changed"), err, nameErr)
	}
	return nil
}

type cronWriterInstallation struct {
	Schema        string
	Path          string
	Content       string
	FileMode      uint32
	ParentMaxMode uint32
	Ancestors     []apkTransitionIdentity
	Changed       []syscall.Timespec
}

func (plan cronWriterInstallation) digest() (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

func observeCronWriterInstallation(root string) (_ cronWriterInstallation, result error) {
	plan := cronWriterInstallation{
		Schema: "syswarden-standalone-cron-writer-v1", Path: "/" + nativeCronWriterPath,
		Content: nativeCronWriterContent, FileMode: 0600, ParentMaxMode: 0755,
	}
	host, err := os.OpenRoot(root)
	if err != nil {
		return plan, err
	}
	defer func() { result = errors.Join(result, host.Close()) }()
	for _, name := range []string{".", "usr", "usr/lib", "usr/lib/syswarden"} {
		info, err := host.Lstat(name)
		if name == "usr/lib/syswarden" && errors.Is(err, os.ErrNotExist) {
			return plan, nil
		}
		if err != nil {
			return plan, err
		}
		if !info.IsDir() || info.Mode().Perm()&0022 != 0 || !serviceFileOwnedByCurrentUser(info) {
			return plan, fmt.Errorf("unsafe scheduling asset parent %s", name)
		}
		plan.Ancestors = append(plan.Ancestors, nativeUpdateStableDirectoryIdentity(info))
		plan.Changed = append(plan.Changed, info.Sys().(*syscall.Stat_t).Ctim)
	}
	return plan, nil
}

func prepareCronWriterAsset(root string, guard func() error, approved string) (published bool, result error) {
	lease, err := cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
	if err == nil {
		return false, errors.Join(lease.Validate(), lease.Close())
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if guard == nil {
		return false, errors.New("scheduling asset installation guard is absent")
	}
	if err := guard(); err != nil {
		return false, err
	}
	plan, err := observeCronWriterInstallation(root)
	if err != nil {
		return false, err
	}
	digest, err := plan.digest()
	if err != nil {
		return false, err
	}
	createParent := len(plan.Ancestors) == 3
	if approved != digest {
		return false, fmt.Errorf("standalone installation requires the private scheduling asset %s (0600, SHA256 %s, create parent directory: %t). Review this file-only operation, then repeat 'syswarden install --approve-plan %s'", plan.Path, apkTransitionDigest([]byte(plan.Content)), createParent, digest)
	}
	// Revalidate the approved ancestry under the retained directory handle
	// before each exclusive creation. An interrupted directory creation needs
	// a fresh review that binds the newly present parent.
	lib, err := openExistingPinnedServiceDirectory(filepath.Join(root, "usr/lib"))
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, closeAPKExecutionDirectory(lib)) }()
	check := func() error {
		if err := guard(); err != nil {
			return err
		}
		current, err := observeCronWriterInstallation(root)
		if err != nil {
			return err
		}
		if !slices.Equal(current.Ancestors, plan.Ancestors) || !slices.Equal(current.Changed, plan.Changed) {
			return errors.New("standalone scheduling asset ancestry changed after review")
		}
		info, err := lib.file.Stat()
		if err != nil || nativeUpdateStableDirectoryIdentity(info) != plan.Ancestors[2] {
			return errors.Join(errors.New("standalone scheduling asset library directory changed"), err)
		}
		return nil
	}
	if err := check(); err != nil {
		return false, err
	}
	if createParent {
		if err := lib.root.Mkdir("syswarden", os.FileMode(plan.ParentMaxMode)); err != nil {
			return false, err
		}
		info, err := lib.root.Lstat("syswarden")
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !serviceFileOwnedByCurrentUser(info) {
			return false, errors.Join(errors.New("new scheduling asset directory changed"), err)
		}
		plan.Ancestors = append(plan.Ancestors, nativeUpdateStableDirectoryIdentity(info))
		plan.Changed = append(plan.Changed, info.Sys().(*syscall.Stat_t).Ctim)
		changed, err := lib.file.Stat()
		if err != nil {
			return false, err
		}
		plan.Changed[2] = changed.Sys().(*syscall.Stat_t).Ctim
		if err := lib.sync(); err != nil {
			return false, err
		}
	}
	parent, err := openCronWriterAssetParent(root)
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, parent.Close()) }()
	if err := check(); err != nil {
		return false, err
	}
	if err := revalidateCronWriterAssetParent(root, parent); err != nil {
		return false, err
	}
	name := filepath.Base(nativeCronWriterPath)
	directory, err := parent.Open(".")
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, directory.Close()) }()
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, plan.FileMode)
	if err != nil {
		return false, fmt.Errorf("stage an unnamed scheduling asset: %w", err)
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := file.Chmod(os.FileMode(plan.FileMode)); err != nil {
		return false, err
	}
	written, writeErr := file.WriteString(nativeCronWriterContent)
	if written != len(nativeCronWriterContent) && writeErr == nil {
		writeErr = errors.New("incomplete scheduling asset publication")
	}
	err = errors.Join(writeErr, file.Sync())
	if err != nil {
		return false, err
	}
	if err := check(); err != nil {
		return false, err
	}
	if err := revalidateCronWriterAssetParent(root, parent); err != nil {
		return false, err
	}
	// Only the complete, synced inode acquires the final name. An interrupted
	// write closes the unnamed file without blocking a new review.
	if err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", file.Fd()), int(directory.Fd()), name, unix.AT_SYMLINK_FOLLOW); err != nil {
		return false, err
	}
	changed, err := directory.Stat()
	if err != nil {
		return false, err
	}
	plan.Changed[3] = changed.Sys().(*syscall.Stat_t).Ctim
	if err := directory.Sync(); err != nil {
		return false, err
	}
	lease, err = cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
	if err != nil {
		return false, err
	}
	defer func() { result = errors.Join(result, lease.Close()) }()
	created, statErr := file.Stat()
	named, nameErr := parent.Lstat(name)
	if statErr != nil || nameErr != nil || !os.SameFile(created, named) {
		return false, errors.Join(errors.New("published scheduling asset changed"), statErr, nameErr)
	}
	return true, errors.Join(check(), lease.Validate())
}

func retireStandaloneCronWriterAsset() error {
	guard := func() error {
		if err := VerifyCronRemovalLifecycle(); err != nil {
			return err
		}
		if err := PreflightStandaloneUninstall(); err != nil {
			return err
		}
		return ReattestFirewallStatePreparedForRemoval()
	}
	verifyEmpty := func(lease *cronstate.WriterLease) error {
		options := cronstate.DefaultOptions(ReadOnlyRootCrontabEvidence)
		options.RevalidateLifecycle = guard
		if lease != nil {
			return lease.VerifyEmptyForRemoval(options)
		}
		return cronstate.VerifyAbsentForRemoval(options)
	}
	return retireCronWriterAsset("/", guard, verifyEmpty)
}

func retireCronWriterAsset(root string, guard func() error, verifyEmpty func(*cronstate.WriterLease) error) (result error) {
	if guard == nil || verifyEmpty == nil {
		return errors.New("scheduling asset retirement requires complete independent guards")
	}
	if err := guard(); err != nil {
		return err
	}
	lease, err := cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
	if errors.Is(err, os.ErrNotExist) {
		if err := guard(); err != nil {
			return err
		}
		return verifyEmpty(nil)
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lease.Close()) }()
	if err := verifyEmpty(lease); err != nil {
		return err
	}
	parent, err := openCronWriterAssetParent(root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, parent.Close()) }()
	if err := guard(); err != nil {
		return err
	}
	if err := lease.Validate(); err != nil {
		return err
	}
	if err := revalidateCronWriterAssetParent(root, parent); err != nil {
		return err
	}
	if err := parent.Remove(filepath.Base(nativeCronWriterPath)); err != nil {
		return err
	}
	directory, err := parent.Open(".")
	if err != nil {
		return err
	}
	if err := errors.Join(directory.Sync(), directory.Close()); err != nil {
		return err
	}
	// Only an empty dedicated leaf can disappear. Preserve every neighbor.
	host, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, host.Close()) }()
	if err := guard(); err != nil {
		return err
	}
	if err := revalidateCronWriterAssetParent(root, parent); err != nil {
		return err
	}
	err = host.Remove("usr/lib/syswarden")
	if err != nil && !errors.Is(err, syscall.ENOTEMPTY) && !errors.Is(err, syscall.EEXIST) {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	return verifyEmpty(nil)
}
