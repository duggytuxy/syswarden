//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const nativeUpdateExecReadyLimit = 2 * time.Second

type nativeUpdateInstallerCustody struct {
	path       string
	parent     *pinnedServiceDirectory
	parentInfo os.FileInfo
	file       *os.File
	expected   nativeActivationRuntimeFile
}

// CLOEXEC pipe EOF can precede the executable image switch on Linux. Retain
// the independently selected installer, and never authorize the inherited image.
func holdNativeUpdateInstaller(path string) (_ *nativeUpdateInstallerCustody, result error) {
	parent, err := openExistingPinnedServiceDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	held := &nativeUpdateInstallerCustody{path: path, parent: parent}
	defer func() {
		if result != nil {
			result = errors.Join(result, held.Close())
		}
	}()
	held.parentInfo, err = parent.root.Stat(".")
	if err != nil {
		return nil, err
	}
	held.file, err = parent.root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	held.expected, err = historicalNativeFile(held.file)
	if err != nil {
		return nil, err
	}
	id := held.expected.Identity
	if int64(id.UID) != int64(os.Geteuid()) || int64(id.GID) != int64(os.Getegid()) || id.Mode&0022 != 0 || id.Mode&0111 == 0 || id.Links != 1 {
		return nil, errors.New("selected native installer is not protected")
	}
	return held, held.Validate()
}
func (held *nativeUpdateInstallerCustody) Close() error {
	if held == nil {
		return nil
	}
	var err error
	if held.file != nil {
		err = held.file.Close()
		held.file = nil
	}
	if held.parent != nil {
		err = errors.Join(err, closeAPKExecutionDirectory(held.parent))
		held.parent = nil
	}
	return err
}
func (held *nativeUpdateInstallerCustody) Validate() error {
	if held == nil || held.file == nil || held.parent == nil {
		return errors.New("selected native installer custody is closed")
	}
	namedParent, err := os.Lstat(filepath.Dir(held.path))
	openedParent, e := held.parent.root.Stat(".")
	if err != nil || e != nil || nativeUpdateStableDirectoryIdentity(namedParent) != nativeUpdateStableDirectoryIdentity(held.parentInfo) || nativeUpdateStableDirectoryIdentity(openedParent) != nativeUpdateStableDirectoryIdentity(held.parentInfo) {
		return errors.Join(err, e, errors.New("selected native installer parent changed"))
	}
	actual, err := historicalNativeFile(held.file)
	if err != nil || actual != held.expected {
		return errors.Join(err, errors.New("selected native installer bytes or metadata changed"))
	}
	named, err := held.parent.root.Lstat(filepath.Base(held.path))
	if err != nil {
		return err
	}
	st, ok := named.Sys().(*syscall.Stat_t)
	if !ok || apkTransitionStat(st) != held.expected.Identity {
		return errors.New("selected native installer named inode changed")
	}
	finalParent, err := os.Lstat(filepath.Dir(held.path))
	if err != nil || nativeUpdateStableDirectoryIdentity(finalParent) != nativeUpdateStableDirectoryIdentity(held.parentInfo) {
		return errors.Join(err, errors.New("selected native installer parent changed during validation"))
	}
	return nil
}
func waitNativeUpdateInstaller(ctx context.Context, pid int, coordinator apkNativeProcess, held *nativeUpdateInstallerCustody) (apkNativeProcess, error) {
	return waitNativeUpdateInstallerWith(ctx, pid, coordinator, held, observeAPKNativeProcess, nativeUpdateExecReadyLimit)
}
func waitNativeUpdateInstallerWith(ctx context.Context, pid int, coordinator apkNativeProcess, held *nativeUpdateInstallerCustody, observe func(context.Context, int) (apkNativeProcess, error), limit time.Duration) (current apkNativeProcess, result error) {
	if ctx == nil || pid <= 1 || coordinator.PID != os.Getpid() || coordinator.Start == 0 || !validSHA256(coordinator.Executable.SHA256) || observe == nil || limit <= 0 || limit > nativeUpdateExecReadyLimit {
		return current, errors.New("native installer readiness has invalid authority")
	}
	bounded, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var start uint64
	for {
		if err := bounded.Err(); err != nil {
			return current, err
		}
		if err := held.Validate(); err != nil {
			return current, err
		}
		observed, err := observe(bounded, pid)
		if err != nil {
			return current, err
		}
		current = observed
		if current.PID != pid || current.ParentPID != coordinator.PID || current.Start == 0 || start != 0 && current.Start != start {
			return current, errors.New("native child identity changed before installer readiness")
		}
		start = current.Start
		if current.Executable == held.expected {
			if err := held.Validate(); err != nil {
				return current, err
			}
			return current, bounded.Err()
		}
		if current.Executable != coordinator.Executable {
			return current, errors.New("native child has an unrelated executable before installer readiness")
		}
		timer := time.NewTimer(2 * time.Millisecond)
		select {
		case <-bounded.Done():
			timer.Stop()
			return current, bounded.Err()
		case <-timer.C:
		}
	}
}
