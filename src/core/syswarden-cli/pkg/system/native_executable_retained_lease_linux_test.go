//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func requireActualRetainedWriteLease(t *testing.T, a *nativeExecutableFenceAttempt) {
	t.Helper()
	kind, err := unix.FcntlInt(a.image.file.Fd(), unix.F_GETLEASE, 0)
	if err != nil || kind != unix.F_WRLCK {
		t.Fatal("original kernel write lease was not retained", kind, err)
	}
	if err := a.unbrokenRetainedLease(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestNativeExecutableRetainedLeaseRestoresThreeExactImages(t *testing.T) {
	for _, name := range []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath} {
		t.Run(filepath.Base(name), func(t *testing.T) {
			host, path, original := nativeFixedFenceFixture(t, name)
			a, err := prepareNativeExecutableFence(t.Context(), host, name, original)
			if a != nil {
				defer a.close()
			}
			if err != nil {
				t.Fatal(err)
			}
			copy := *a
			if err := copy.commitRetainingLease(t.Context()); err == nil {
				t.Fatal("copied image owner changed original mode")
			}
			if err := a.commitRetainingLease(t.Context()); err != nil {
				t.Fatal(err)
			}
			requireActualRetainedWriteLease(t, a)
			if a.physicalErr != nil || a.physical != a.image.fenced || a.physical.Identity.Mode != original.Identity.Mode&^0111 {
				t.Fatal("fenced physical tuple is not the actual original inode", a.physicalErr)
			}
			if err := a.image.Validate(false); err != nil {
				t.Fatal("held-descriptor validation broke its own lease", err)
			}
			requireActualRetainedWriteLease(t, a)
			if err := a.restoreRetainingLease(t.Context()); err != nil {
				t.Fatal(err)
			}
			requireActualRetainedWriteLease(t, a)
			if !a.restoreApplied || !a.restoreSynced || !a.restored || a.physicalErr != nil || a.physical != a.image.fenced {
				t.Fatal("exact restored physical state was not retained", a.physicalErr)
			}
			normalized := a.physical
			normalized.Identity.ChangedSec = original.Identity.ChangedSec
			normalized.Identity.ChangedNS = original.Identity.ChangedNS
			if normalized != original {
				t.Fatal("restoration changed more than original mode and ctime")
			}
			if err := a.restoreRetainingLease(t.Context()); err == nil {
				t.Fatal("restoration was repeated")
			}
			if err := a.close(); err != nil {
				t.Fatal(err)
			}
			if err := runNativeFixtureSleep(t, host, path); err != nil {
				t.Fatal("restored real executable did not run after explicit closure", err)
			}
		})
	}
}

// O_NONBLOCK produces a real open attempt without waiting for the global
// kernel lease-break timeout. The failed opener still requests a lease break.
func TestNativeExecutableRetainedLeaseBreakIsSticky(t *testing.T) {
	for _, phase := range []string{"fenced", "restored"} {
		t.Run(phase, func(t *testing.T) {
			host, path, original := historicalExecutableFixture(t)
			a, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
			if a != nil {
				defer a.close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := a.commitRetainingLease(t.Context()); err != nil {
				t.Fatal(err)
			}
			if phase == "restored" {
				if err := a.restoreRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			fd, openErr := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if fd >= 0 {
				if closeErr := unix.Close(fd); closeErr != nil {
					t.Fatal(closeErr)
				}
			}
			if !errors.Is(openErr, unix.EWOULDBLOCK) {
				t.Fatal("actual independent read-open did not contend on the write lease", openErr)
			}
			if err := a.unbrokenRetainedLease(t.Context()); err == nil || a.leaseFailure == nil {
				t.Fatal("actual kernel lease break was not retained", err)
			}
			first := a.leaseFailure
			// The test deliberately changes the kernel state. Production has no
			// reacquisition path that can erase the original break observation.
			if _, err := unix.FcntlInt(a.image.file.Fd(), unix.F_SETLEASE, unix.F_UNLCK); err != nil {
				t.Fatal(err)
			}
			if _, err := unix.FcntlInt(a.image.file.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
				t.Fatal(err)
			}
			if err := a.unbrokenRetainedLease(t.Context()); err != first {
				t.Fatal("reacquired kernel lease erased the original custody break", err)
			}
			if err := a.restoreRetainingLease(t.Context()); err == nil {
				t.Fatal("broken or already restored owner authorized another mode effect")
			}
			a.observeRetainedPhysical()
			expectedMode := original.Identity.Mode &^ 0111
			if phase == "restored" {
				expectedMode = original.Identity.Mode
			}
			if a.physicalErr != nil || a.physical.Identity.Mode != expectedMode {
				t.Fatal("lease refusal misreported or rewrote actual physical mode", a.physicalErr)
			}
			if err := a.close(); err != nil {
				t.Fatal(err)
			}
			runErr := runNativeFixtureSleep(t, host, path)
			if phase == "restored" && runErr != nil || phase == "fenced" && !errors.Is(runErr, syscall.EACCES) {
				t.Fatal("actual execution after closure disagrees with recorded physical mode", runErr)
			}
		})
	}
}

func TestNativeExecutableRetainedLeaseActualModeSyncCuts(t *testing.T) {
	for _, phase := range []string{"fence-mode", "fence-sync", "restore-mode", "restore-sync"} {
		t.Run(phase, func(t *testing.T) {
			host, path, original := historicalExecutableFixture(t)
			a, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
			if a != nil {
				defer a.close()
			}
			if err != nil {
				t.Fatal(err)
			}
			restoring := phase == "restore-mode" || phase == "restore-sync"
			if restoring {
				if err := a.commitRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := a.changeRestoreModeRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
				if phase == "restore-sync" {
					if err := a.syncRestoreMode(); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				if err := a.changeFenceModeRetainingLease(t.Context()); err != nil {
					t.Fatal(err)
				}
				if phase == "fence-sync" {
					if err := a.syncFenceMode(); err != nil {
						t.Fatal(err)
					}
				}
			}
			requireActualRetainedWriteLease(t, a)
			a.observeRetainedPhysical()
			expectedMode := original.Identity.Mode &^ 0111
			if restoring {
				expectedMode = original.Identity.Mode
			}
			if a.restored || !restoring && a.committed || a.physicalErr != nil || a.physical.Identity.Mode != expectedMode {
				t.Fatal("actual partial effect became a settled or imaginary physical phase", a.physicalErr)
			}
			if err := a.close(); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil || uint32(info.Mode().Perm()) != expectedMode&0777 {
				t.Fatal("close silently changed the actual partial mode", err)
			}
			runErr := runNativeFixtureSleep(t, host, path)
			if restoring && runErr != nil || !restoring && !errors.Is(runErr, syscall.EACCES) {
				t.Fatal("partial restored mode was falsely treated as continued mode fencing", runErr)
			}
		})
	}
}

func TestNativeExecutableRetainedLeaseCanceledRestoreHasNoModeEffect(t *testing.T) {
	host, _, original := historicalExecutableFixture(t)
	a, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
	if a != nil {
		defer a.close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := a.commitRetainingLease(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.restoreRetainingLease(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled restoration was not refused", err)
	}
	if a.restoreAttempted || a.restoreApplied || a.leaseFailure != nil {
		t.Fatal("cancellation fabricated an effect or kernel lease break")
	}
	requireActualRetainedWriteLease(t, a)
}
