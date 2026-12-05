//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const apkManagedInstallArchive = "managed-install-original.apk"

func inspectAPKManagedReleaseMembers(ctx context.Context, file *os.File, release *apkManagedRelease) ([]apkTransitionMember, error) {
	inventory, header, err := readAPKTransitionInventory(ctx, file)
	if err != nil {
		return nil, err
	}
	target := packageTarget{packageName: release.Name, os: "linux", architecture: "amd64", format: packageFormatAPK, filename: release.Artifact.Filename, installer: "/sbin/apk"}
	if err := attestNativePackageHeaderWith(ctx, target, release.Version, file, func(context.Context, *os.File) (nativePackageHeaderIdentity, error) { return header, nil }); err != nil {
		return nil, err
	}
	hook, err := apkTransitionRecoveryHook(inventory)
	if err != nil || hook.Path != apkRecoveryHookSourcePath {
		return nil, errors.Join(errors.New("APK first installation requires a signed managed-hook source"), err)
	}
	cli := ""
	for _, member := range inventory {
		if member.Stream == "apk-data" && member.Path == qualificationPackageCLIPath && !member.Directory {
			cli = member.SHA256
		}
	}
	if !validSHA256(cli) {
		return nil, errors.New("managed APK archive lacks its authenticating CLI")
	}
	checksum, err := readAuthenticatedAPKRegistrationChecksum(ctx, file)
	if err != nil {
		return nil, err
	}
	release.NativeChecksum, release.CLISHA256, release.HookSHA256 = checksum, cli, hook.SHA256
	return inventory, nil
}

func retainAPKManagedArchive(ctx context.Context, journal *pinnedServiceDirectory, sealed *os.File, artifact updateArtifact) (result error) {
	if _, err := journal.root.Lstat(apkManagedInstallArchive); err == nil {
		// The complete signed readback independently admits a concurrent publication.
		return journal.sync()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := unix.Openat(journal.fd, ".", unix.O_RDWR|unix.O_CLOEXEC|unix.O_TMPFILE, 0600)
	if err != nil {
		return err
	}
	stage := os.NewFile(uintptr(fd), "private-managed-apk-original")
	defer func() { result = errors.Join(result, stage.Close()) }()
	digest := sha256.New()
	size, err := io.Copy(io.MultiWriter(stage, digest), io.NewSectionReader(sealed, 0, artifact.Size+1))
	if err != nil || size != artifact.Size || hex.EncodeToString(digest.Sum(nil)) != artifact.SHA256 {
		return errors.Join(errors.New("APK archival copy differs from the submitted signed bytes"), err)
	}
	if err := stage.Chmod(0400); err != nil {
		return err
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", stage.Fd()), journal.fd, apkManagedInstallArchive, unix.AT_SYMLINK_FOLLOW)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return journal.sync()
}

func verifyRetainedAPKManagedArchive(ctx context.Context, journal *pinnedServiceDirectory, release apkManagedRelease) (result error) {
	file, err := journal.root.OpenFile(apkManagedInstallArchive, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	id, err := verifyAPKRemovalReleaseDescriptor(ctx, file, release.Artifact)
	if err != nil || id.Mode != syscall.S_IFREG|0400 {
		return errors.Join(errors.New("retained managed APK differs from the signed release"), err)
	}
	observed := release
	if _, err := inspectAPKManagedReleaseMembers(ctx, file, &observed); err != nil {
		return err
	}
	if release.NativeChecksum != observed.NativeChecksum || release.CLISHA256 != observed.CLISHA256 || release.HookSHA256 != observed.HookSHA256 {
		return errors.New("managed APK closure differs from the retained authenticated archive members")
	}
	current, err := journal.root.Lstat(apkManagedInstallArchive)
	if err != nil || id != apkTransitionStat(current.Sys().(*syscall.Stat_t)) {
		return errors.Join(errors.New("retained APK archive changed during authentication"), err)
	}
	return ctx.Err()
}
