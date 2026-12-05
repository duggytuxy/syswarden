//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

const apkRemovalNativeLockStopProfile = "syswarden-apk-removal-native-lock-stop/v2"

// This prospective profile leaves the original six-argument profile unchanged.
// It suppresses reviewed logfile, cache and uvol mutations before admission.
// It does not prove a nonempty changeset or authorize native resumption.
func apkRemovalStoppedNativeArguments(selected string) ([]string, error) {
	if !validNativeProductPackageName(selected) {
		return nil, errors.New("APK stopped-native selected identity is invalid")
	}
	return []string{"/sbin/apk", "--no-network", "--no-logfile", "--no-cache", "--repositories-file=/proc/self/fd/8", "--uvol-manager=none", "--interactive", "-v", "del", selected}, nil
}

func execAPKRemovalStoppedChild(ctx context.Context, parent apkNativeProcess, file *os.File, expected nativeActivationRuntimeFile, selected string, repositories *os.File, binding apkRemovalRepositoryBinding) error {
	arguments, err := apkRemovalStoppedNativeArguments(selected)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := prepareAPKRemovalChildExec(ctx, parent, file, expected); err != nil {
		return err
	}
	if repositories == nil || repositories.Fd() != apkRemovalRepositoryFD {
		return errors.New("APK guarded exec lacks its fixed original repository descriptor")
	}
	if err := attestAPKRemovalRepositoryDescriptor(repositories.Fd(), binding, unix.FD_CLOEXEC); err != nil {
		return err
	}
	image := fmt.Sprintf("/proc/self/fd/%d", file.Fd())
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LC_ALL=C", "LANG=C"}
	// Containment has unshared this locked thread's descriptor table and
	// marked every descriptor above stderr CLOEXEC. Only this FD survives.
	if _, err := unix.FcntlInt(repositories.Fd(), unix.F_SETFD, 0); err != nil {
		return err
	}
	err = unix.Exec(image, arguments, env)
	_, restoreErr := unix.FcntlInt(repositories.Fd(), unix.F_SETFD, unix.FD_CLOEXEC)
	runtime.KeepAlive(file)
	runtime.KeepAlive(repositories)
	return errors.Join(err, restoreErr)
}

// Only this packet carries the original stopped task's pidfd. It never carries
// a lock OFD, a resume grant, a plan-only authorization or a hook acknowledgment.
type apkRemovalNativeLockStopOffer struct {
	Schema       string                      `json:"schema"`
	Profile      string                      `json:"profile"`
	Challenge    string                      `json:"challenge"`
	BootID       string                      `json:"boot_id"`
	Supervisor   apkNativeProcess            `json:"supervisor"`
	Native       apkNativeProcess            `json:"native"`
	Lock         apkDatabaseLockProposal     `json:"lock"`
	Descriptor   int                         `json:"descriptor"`
	MountID      uint64                      `json:"mount_id"`
	Tracer       int                         `json:"tracer"`
	StopSequence uint64                      `json:"stop_sequence"`
	Repositories apkRemovalRepositoryBinding `json:"repositories"`
}

const apkRemovalNativeLockStopOfferSchema = "syswarden-apk-removal-native-lock-stop-offer/v2"
