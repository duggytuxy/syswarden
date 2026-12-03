//go:build linux && amd64

package system

import (
	"context"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// These exercise real protected files and kernel leases, without constructing
// a keeper, approval or journal authority. The full live recovery remains a
// separate connected scenario prerequisite.
func TestAPKNoEffectObservationUsesActualSelectedDescriptor(t *testing.T) {
	for _, name := range []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath} {
		t.Run(name, func(t *testing.T) {
			host, _, original := nativeFixedFenceFixture(t, name)
			a, err := prepareNativeExecutableFence(t.Context(), host, name, original)
			if a != nil {
				defer a.close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := observeAPKNoEffectImage(t.Context(), host, name, original, a); err == nil {
				t.Fatal("unselected acquired lease was adopted")
			}
			if err := a.selectRetainedLease(t.Context()); err != nil {
				t.Fatal(err)
			}
			actual, err := observeAPKNoEffectImage(t.Context(), host, name, original, a)
			if err != nil || actual != original {
				t.Fatal("unchanged retained image was refused", err)
			}
			requireActualRetainedWriteLease(t, a)
			if a.commitAttempted || a.modeApplied || a.restoreAttempted {
				t.Fatal("no-effect observation changed mode state")
			}
		})
	}
}

func TestAPKNoEffectObservationRetainsFailedLeaseAcquisition(t *testing.T) {
	host, path, original := historicalExecutableFixture(t)
	reader, err := os.OpenInRoot(host, systemFixtureRelative(t, host, path))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	a, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
	if a != nil {
		defer a.close()
	}
	if err == nil || a == nil || a.image.file == nil || a.leaseHeld {
		t.Fatal("fixture did not produce a real failed write-lease acquisition", err)
	}
	actual, err := observeAPKNoEffectImage(t.Context(), host, qualificationPackageCLIPath, original, a)
	if err != nil || actual != original {
		t.Fatal("exact no-effect failed acquisition was not observable", err)
	}
	kind, err := unix.FcntlInt(a.image.file.Fd(), unix.F_GETLEASE, 0)
	if err != nil || kind != unix.F_UNLCK || a.retainingLease {
		t.Fatal("observation acquired or fabricated a lease", err)
	}
}

func TestAPKNoEffectObservationRefusesRealChangesAndBreaks(t *testing.T) {
	for _, kind := range []string{"copied", "changed-name", "kernel-break", "mode-effect", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			host, path, original := historicalExecutableFixture(t)
			a, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
			if a != nil {
				defer a.close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := a.selectRetainedLease(t.Context()); err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			observed := a
			switch kind {
			case "copied":
				copy := *a
				observed = &copy
			case "changed-name":
				if err := os.Rename(path, path+".preserved"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("administrator replacement"), 0600); err != nil {
					t.Fatal(err)
				}
			case "kernel-break":
				fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if fd >= 0 {
					if closeErr := unix.Close(fd); closeErr != nil {
						t.Fatal(closeErr)
					}
				}
				if err != unix.EWOULDBLOCK {
					t.Fatal("fixture did not request an actual kernel lease break", err)
				}
			case "mode-effect":
				if err := a.changeFenceModeRetainingLease(ctx); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := observeAPKNoEffectImage(ctx, host, qualificationPackageCLIPath, original, observed); err == nil {
				t.Fatal("no-effect observation accepted an altered attempt", kind)
			}
			if kind == "kernel-break" && a.leaseFailure == nil {
				t.Fatal("actual lease loss was not sticky")
			}
			if kind == "changed-name" {
				raw, err := readSystemTestFileAt(host, systemFixtureRelative(t, host, path))
				if err != nil || string(raw) != "administrator replacement" {
					t.Fatal("refusal changed unrelated replacement", err)
				}
			}
		})
	}
}

func TestAPKNoEffectUnopenedImageIsOnlyAnObservation(t *testing.T) {
	host, path, original := historicalExecutableFixture(t)
	actual, err := observeAPKNoEffectImage(t.Context(), host, qualificationPackageCLIPath, original, nil)
	if err != nil || actual != original {
		t.Fatal("unopened exact source was refused", err)
	}
	if err := os.Rename(path, path+".preserved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".preserved", path); err != nil {
		t.Fatal(err)
	}
	if _, err := observeAPKNoEffectImage(t.Context(), host, qualificationPackageCLIPath, original, nil); err == nil {
		t.Fatal("unopened observation followed a substituted symlink")
	}
}

func TestAPKNoEffectConsumerObservationCannotReconstructOwner(t *testing.T) {
	var p *apkRemovalExecutionPreparation
	if _, err := p.journalNoEffectObservation(context.Background(), nil); err == nil {
		t.Fatal("nil preparation reconstructed no-effect observation")
	}
	original := &apkRemovalExecutionPreparation{}
	original.owner = original
	copy := *original
	if _, err := copy.journalNoEffectObservation(context.Background(), nil); err == nil {
		t.Fatal("copied preparation reconstructed no-effect observation")
	}
}
