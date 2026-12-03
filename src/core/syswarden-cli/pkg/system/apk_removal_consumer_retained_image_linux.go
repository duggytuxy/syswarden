//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"syscall"
)

// The scanner reads exact bytes through the original retained writable file,
// then compares both original and installed names using metadata only. A path
// reopen here would itself request a kernel write-lease break.
func (scanner firewallRemovalProcessScanner) removalConsumerRetainedImage(ctx context.Context, name string, expected nativeActivationRuntimeFile, a *nativeExecutableFenceAttempt, index int) (os.FileInfo, error) {
	paths := [3]string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath}
	if index < 0 || index >= len(paths) || !a.original() || a.image.file == nil || !a.retainingLease || a.image.path != paths[index] || expected == (nativeActivationRuntimeFile{}) {
		return nil, errors.New("APK retained consumer observation lacks its fixed original image owner")
	}
	if err := a.unbrokenRetainedLease(ctx); err != nil {
		return nil, err
	}
	actual, err := historicalNativeFile(a.image.file)
	if err != nil || actual != expected {
		return nil, errors.Join(errors.New("APK retained consumer image differs from its exact observed phase"), err)
	}
	named, err := scanner.lstat(name)
	if err != nil {
		return nil, err
	}
	bound, err := a.image.root.Lstat(a.image.path)
	if err != nil {
		return nil, err
	}
	for _, info := range []os.FileInfo{named, bound} {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || apkTransitionStat(st) != actual.Identity {
			return nil, errors.New("APK retained consumer image name differs from its held inode")
		}
	}
	if err := a.unbrokenRetainedLease(ctx); err != nil {
		return nil, err
	}
	return named, nil
}
