//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func apkManagedDirectoryMount(dir *pinnedServiceDirectory) (uint64, error) {
	held, err := activationCronieDescriptorMount(dir.fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return 0, err
	}
	named, err := activationCronieDescriptorMount(unix.AT_FDCWD, dir.file.Name(), unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || held != named {
		return 0, errors.Join(errors.New("APK publication directory mount changed"), err)
	}
	return held, nil
}

func checkAPKManagedMounts(journal, hook *pinnedServiceDirectory) error {
	return compareAPKManagedMounts(journal, hook, apkManagedDirectoryMount)
}

func compareAPKManagedMounts(journal, hook *pinnedServiceDirectory, observe func(*pinnedServiceDirectory) (uint64, error)) error {
	source, err := observe(journal)
	if err != nil {
		return err
	}
	target, err := observe(hook)
	if err != nil || source == 0 || source != target {
		return errors.Join(errors.New("APK managed hook and private journal require the same mount"), err)
	}
	return nil
}

// The kernel move and each recovery move use the held directories on one mount.
func renameAPKManagedEntry(from *pinnedServiceDirectory, src string, to *pinnedServiceDirectory, dst string) error {
	if err := checkAPKManagedMounts(from, to); err != nil {
		return err
	}
	return unix.Renameat2(from.fd, src, to.fd, dst, unix.RENAME_NOREPLACE)
}

// Missing journal directories are later created below the deepest existing
// protected parent. This preflight must leave a fresh host untouched.
func preflightAPKManagedHookMounts(ctx context.Context, host string, origin apkManagedHookParent, compare func(*pinnedServiceDirectory, *pinnedServiceDirectory) error) (result error) {
	root, err := openAPKLauncherLifecycleAnchor(ctx, host)
	if err != nil {
		return err
	}
	store := &apkLauncherLifecycleStore{ctx: ctx, host: host, anchor: root}
	defer func() { result = errors.Join(result, store.close()) }()
	if err := store.pin("var"); err != nil {
		return err
	}
	path := "var"
	for _, candidate := range []string{"var/backups", strings.TrimPrefix(apkLauncherLifecycleRoot, "/")} {
		if _, err := root.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return err
		}
		if err := store.pin(candidate); err != nil {
			return err
		}
		path = candidate
	}
	parent, err := openExistingPinnedServiceDirectory(filepath.Join(host, path))
	if err != nil {
		return err
	}
	defer parent.close()
	hookPath := apkTransitionGateDirectory
	if origin.Absent {
		hookPath = "etc/apk"
	}
	hook, observed, err := store.openManagedDirectory(hookPath)
	if err != nil {
		return err
	}
	defer hook.close()
	observed.Absent = origin.Absent
	if observed != origin {
		return errors.New("APK hook directory generation changed before native dispatch")
	}
	freeName := apkManagedHookName
	if origin.Absent {
		freeName = "commit_hooks.d"
	}
	if _, err := hook.root.Lstat(freeName); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("originally absent APK hook or directory became occupied before native dispatch"), err)
	}
	if err := compare(parent, hook); err != nil {
		return err
	}
	return store.check()
}
