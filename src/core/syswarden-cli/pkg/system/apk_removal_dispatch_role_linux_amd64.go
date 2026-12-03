//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"runtime"
	"time"
)

// RunAPKRemovalRole is the fixed descriptor-bound family bootstrap. The role
// string grants no authority: the native handler authenticates its inherited
// original supervisor socket, source image and native image before exec. The
// public uninstall route does not issue this launch while admission is absent.
func RunAPKRemovalRole(ctx context.Context, role string) error {
	if ctx == nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 || role != "native" && role != "native-lock-stop" && role != "supervisor-lock-stop" && role != "keeper-lock-stop" && role != "outside-lock-stop" && role != "outside-preparation" {
		return errors.New("APK removal role requires its fixed root bootstrap entry")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// These roles first authenticate their inherited bootstrap under the old
	// generic cap, then adopt the original preparation deadline when present.
	if role == "keeper-lock-stop" {
		return runAPKRemovalKeeperEntryRole(ctx)
	}
	if role == "supervisor-lock-stop" {
		return runAPKRemovalGuardedSupervisorRole(ctx)
	}
	limit := 10 * time.Second
	if role == "outside-lock-stop" || role == "outside-preparation" {
		limit = 150 * time.Second
	}
	if role == "outside-preparation" {
		limit = apkRemovalPreparationLifetime
	}
	bounded, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if role == "outside-lock-stop" {
		return runAPKRemovalSourceExecRole(bounded)
	}
	if role == "outside-preparation" {
		return runAPKRemovalPreparationOutsideRole(bounded)
	}
	if role == "native-lock-stop" {
		return runAPKRemovalNativeRoleProfile(bounded, apkRemovalNativeLockStopProfile)
	}
	return runAPKRemovalNativeRole(bounded)
}
