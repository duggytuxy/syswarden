//go:build linux

package security

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type hardeningArtifactAttestor func(*os.Root, string) (fs.FileInfo, error)
type hardeningArtifactRename func(int, string, int, string, uint) error
type hardeningDirectorySync func(*os.Root) error

// Holding the directory entry itself prevents inode number reuse during review
// and quarantine. O_PATH with O_NOFOLLOW also supports a symlink as an object.
func holdHardeningArtifact(root *os.Root, name string) (*os.File, error) {
	if !fs.ValidPath(name) || name == "." || strings.Contains(name, "/") {
		return nil, fs.ErrInvalid
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = directory.Close() }()
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "held-hardening-artifact"), nil
}

func sameHardeningArtifactIdentity(expected, actual fs.FileInfo) bool {
	if expected == nil || actual == nil || !os.SameFile(expected, actual) ||
		expected.Mode() != actual.Mode() || expected.Size() != actual.Size() ||
		!expected.ModTime().Equal(actual.ModTime()) {
		return false
	}
	expectedStat, expectedOK := expected.Sys().(*syscall.Stat_t)
	actualStat, actualOK := actual.Sys().(*syscall.Stat_t)
	return expectedOK && actualOK && expectedStat.Uid == actualStat.Uid &&
		expectedStat.Gid == actualStat.Gid && expectedStat.Nlink == actualStat.Nlink
}

func sameHardeningDirectoryIdentity(expected, actual fs.FileInfo) bool {
	if expected == nil || actual == nil || !expected.IsDir() || !actual.IsDir() ||
		!os.SameFile(expected, actual) || expected.Mode() != actual.Mode() {
		return false
	}
	expectedStat, expectedOK := expected.Sys().(*syscall.Stat_t)
	actualStat, actualOK := actual.Sys().(*syscall.Stat_t)
	return expectedOK && actualOK && expectedStat.Uid == actualStat.Uid &&
		expectedStat.Gid == actualStat.Gid
}

// A retry can recognize a pending quarantine without claiming ownership of
// its contents. The full digest fits the previous 54-byte basename budget.
func hardeningQuarantineName(name string) string {
	digest := sha256.Sum256([]byte(name))
	return ".sw-cis-q2-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func hardeningQuarantineConflict(root *os.Root, name, quarantineName string, err error) error {
	return fmt.Errorf("hardening cleanup is incomplete. Preserve and review the active path %q and the retained quarantine %q before retrying: %w",
		filepath.Join(root.Name(), name), filepath.Join(root.Name(), quarantineName), err)
}

func requireAbsentHardeningQuarantine(root *os.Root, name, quarantineName string) error {
	_, err := root.Lstat(quarantineName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = fs.ErrExist
	}
	return hardeningQuarantineConflict(root, name, quarantineName, err)
}

func restoreHardeningQuarantine(
	root *os.Root,
	directoryFD int,
	name string,
	quarantineName string,
	rename hardeningArtifactRename,
	syncDirectory hardeningDirectorySync,
) error {
	quarantined, err := root.Lstat(quarantineName)
	if err != nil {
		return fmt.Errorf("inspect quarantined hardening artifact %q: %w", filepath.Join(root.Name(), quarantineName), err)
	}
	if err := rename(directoryFD, quarantineName, directoryFD, name, unix.RENAME_NOREPLACE); err != nil {
		// An intervening owner may have published the new active name. Keep
		// both entries in place even if their contents are identical.
		return errors.Join(hardeningQuarantineConflict(root, name, quarantineName, err), syncDirectory(root))
	}
	restored, inspectErr := root.Lstat(name)
	syncErr := syncDirectory(root)
	if inspectErr != nil || !sameHardeningArtifactIdentity(quarantined, restored) || syncErr != nil {
		return errors.Join(fmt.Errorf("quarantined hardening artifact %s was not exactly restored", name), inspectErr, syncErr)
	}
	return nil
}

func quarantineAndRemoveHardeningArtifactUsing(
	root *os.Root,
	name string,
	missingOK bool,
	unlinkFlags int,
	attest hardeningArtifactAttestor,
	rename hardeningArtifactRename,
	syncDirectory hardeningDirectorySync,
) error {
	if syncDirectory == nil {
		return fmt.Errorf("hardening quarantine directory sync is unavailable")
	}
	quarantineName := hardeningQuarantineName(name)
	if err := requireAbsentHardeningQuarantine(root, name, quarantineName); err != nil {
		return err
	}
	held, err := holdHardeningArtifact(root, name)
	if missingOK && errors.Is(err, fs.ErrNotExist) {
		// Another caller could have just moved the active entry into custody.
		return requireAbsentHardeningQuarantine(root, name, quarantineName)
	}
	if err != nil {
		return fmt.Errorf("hold hardening artifact %s before quarantine: %w", name, err)
	}
	defer func() { _ = held.Close() }()
	original, err := held.Stat()
	if err != nil {
		return err
	}
	expected, err := attest(root, name)
	if err != nil {
		return fmt.Errorf("attest hardening artifact %s before quarantine: %w", name, err)
	}
	if !sameHardeningArtifactIdentity(original, expected) {
		return fmt.Errorf("hardening artifact %s changed before review", name)
	}
	directory, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open hardening artifact parent for quarantine: %w", err)
	}
	defer func() { _ = directory.Close() }()
	directoryFD := int(directory.Fd())

	if err := rename(directoryFD, name, directoryFD, quarantineName, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return hardeningQuarantineConflict(root, name, quarantineName, err)
		}
		return fmt.Errorf("quarantine hardening artifact %s atomically: %w", name, err)
	}

	syncErr := syncDirectory(root)
	moved, attestErr := attest(root, quarantineName)
	_, liveErr := root.Lstat(name)
	if attestErr != nil || !sameHardeningArtifactIdentity(expected, moved) || syncErr != nil || !errors.Is(liveErr, fs.ErrNotExist) {
		restoreErr := restoreHardeningQuarantine(
			root, directoryFD, name, quarantineName, rename, syncDirectory,
		)
		if errors.Is(liveErr, fs.ErrNotExist) {
			liveErr = nil
		} else if liveErr == nil {
			liveErr = fmt.Errorf("active hardening path %q reappeared during quarantine", filepath.Join(root.Name(), name))
		}
		return errors.Join(
			fmt.Errorf("could not verify hardening quarantine before removing %s", name),
			liveErr, attestErr,
			syncErr,
			restoreErr,
		)
	}
	if err := unix.Unlinkat(directoryFD, quarantineName, unlinkFlags); err != nil {
		restoreErr := restoreHardeningQuarantine(
			root, directoryFD, name, quarantineName, rename, syncDirectory,
		)
		return errors.Join(
			fmt.Errorf("remove quarantined hardening artifact %s: %w", name, err),
			restoreErr,
		)
	}
	if err := syncDirectory(root); err != nil {
		return fmt.Errorf("sync removal of quarantined hardening artifact %s: %w", name, err)
	}
	return nil
}
