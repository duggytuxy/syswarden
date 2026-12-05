//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func nativeFixedFenceFixture(t *testing.T, name string) (string, string, nativeActivationRuntimeFile) {
	t.Helper()
	host, path, original := historicalExecutableFixture(t)
	if name == qualificationPackageCLIPath {
		return host, path, original
	}
	target := filepath.Join(host, name)
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenInRoot(host, name)
	if err != nil {
		t.Fatal(err)
	}
	original, readErr := historicalNativeFile(f)
	closeErr := f.Close()
	if readErr != nil || closeErr != nil {
		t.Fatal(readErr, closeErr)
	}
	return host, target, original
}

// The fixture copies /bin/sleep to one of the three fixed role names in its
// private test directory. Real execution tests both modes and write-open custody.
func runNativeFixtureSleep(t *testing.T, host, path string) error {
	t.Helper()
	if path != filepath.Join(host, qualificationPackageCLIPath) && path != filepath.Join(host, nativeActivationCorePath) &&
		path != filepath.Join(host, "opt/syswarden/bin/syswarden-tui") {
		t.Fatal("unexpected executable fixture path")
	}
	return exec.CommandContext(t.Context(), path, "0").Run() // #nosec G204 -- The fixed argument and the allowlisted test-owned copy of sleep are required to observe the kernel exec result.
}

// Actual kernel exec and lease effects distinguish the three fixed images.
// No test uses a recorded mode, boolean or hash as an exclusion capability.
func TestNativeExecutableFenceThreeImagesKeepExactPhysicalStates(t *testing.T) {
	for _, name := range []string{qualificationPackageCLIPath, "opt/syswarden/bin/syswarden-tui", nativeActivationCorePath} {
		t.Run(filepath.Base(name), func(t *testing.T) {
			host, path, original := nativeFixedFenceFixture(t, name)
			attempt, err := prepareNativeExecutableFence(t.Context(), host, name, original)
			if attempt != nil {
				defer attempt.close()
			}
			if err != nil {
				t.Fatal(err)
			}
			current, err := historicalNativeFile(attempt.image.file)
			if err != nil || current != original {
				t.Fatal("preparation changed image before mode commit", err)
			}
			copied := *attempt
			if err := copied.commit(t.Context()); err == nil {
				t.Fatal("copied attempt acquired mode authority")
			}
			if err := copied.close(); err == nil {
				t.Fatal("copied attempt closed original descriptor")
			}
			if err := attempt.commit(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := attempt.commit(t.Context()); err == nil {
				t.Fatal("mode commit repeated")
			}
			if !attempt.modeApplied || !attempt.modeSynced || !attempt.committed || attempt.leaseHeld || attempt.physicalErr != nil || attempt.physical != attempt.image.fenced {
				t.Fatal("committed physical state is incomplete")
			}
			if err := runNativeFixtureSleep(t, host, path); !errors.Is(err, syscall.EACCES) {
				t.Fatal("actual fenced image executed", err)
			}
			fenced := attempt.image.fenced
			if err := attempt.restore(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := attempt.restore(t.Context()); err == nil {
				t.Fatal("restoration repeated")
			}
			if !attempt.restoreApplied || !attempt.restoreSynced || !attempt.restored || attempt.physicalErr != nil || attempt.physical != attempt.image.fenced {
				t.Fatal("restored actual state is incomplete")
			}
			if attempt.image.fenced.Identity.Mode != original.Identity.Mode || attempt.image.fenced.SHA256 != original.SHA256 || attempt.image.fenced.Identity.Inode != original.Identity.Inode || fenced.Identity.Mode&0111 != 0 {
				t.Fatal("restoration changed original content or inode")
			}
			if err := runNativeFixtureSleep(t, host, path); !errors.Is(err, syscall.ETXTBSY) {
				t.Fatal("restored image lost its retained writable descriptor", err)
			}
			if err := attempt.close(); err != nil {
				t.Fatal(err)
			}
			if err := runNativeFixtureSleep(t, host, path); err != nil {
				t.Fatal("restored original did not execute after final descriptor closure", err)
			}
		})
	}
}

func TestNativeExecutableFencePartialBusyOwnerRetainsRealDescriptor(t *testing.T) {
	host, path, original := historicalExecutableFixture(t)
	reader, err := os.OpenInRoot(host, systemFixtureRelative(t, host, path))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	attempt, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
	if attempt != nil {
		defer attempt.close()
	}
	if err == nil || attempt == nil || attempt.image == nil || attempt.image.file == nil || attempt.commitAttempted {
		t.Fatal("busy read handle lost its partial original owner", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	physical, err := historicalNativeFile(attempt.image.file)
	if err != nil || physical != original {
		t.Fatal("refused acquisition changed image", err)
	}
	if err := runNativeFixtureSleep(t, host, path); !errors.Is(err, syscall.ETXTBSY) {
		t.Fatal("partial owner released original write-open custody", err)
	}
	if err := attempt.close(); err != nil {
		t.Fatal(err)
	}
	if err := runNativeFixtureSleep(t, host, path); err != nil {
		t.Fatal("partial closure did not release exact descriptor", err)
	}
}

func TestNativeExecutableFenceCancellationDoesNotRestoreOrRepeat(t *testing.T) {
	host, path, original := historicalExecutableFixture(t)
	attempt, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
	if attempt != nil {
		defer attempt.close()
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := attempt.commit(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled pre-effect commit was not refused", err)
	}
	if attempt.commitAttempted {
		t.Fatal("canceled pre-effect commit claims a mode attempt")
	}
	if err := attempt.commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := attempt.restore(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled restoration was not refused", err)
	}
	if attempt.restoreAttempted {
		t.Fatal("canceled restoration claims a chmod attempt")
	}
	if err := attempt.close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatal("effect-free close silently restored execute bits", err)
	}
	if err := runNativeFixtureSleep(t, host, path); !errors.Is(err, syscall.EACCES) {
		t.Fatal("closed un-restored image executed", err)
	}
}

func TestNativeExecutableFenceRefusesUnreviewedPath(t *testing.T) {
	host, _, original := historicalExecutableFixture(t)
	for _, name := range []string{"opt/syswarden/bin/other", "/" + qualificationPackageCLIPath, "opt/syswarden/bin/../bin/syswarden-cli"} {
		attempt, err := prepareNativeExecutableFence(t.Context(), host, name, original)
		if attempt != nil {
			if closeErr := attempt.close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		}
		if err == nil || attempt != nil {
			t.Fatal("unreviewed image path acquired fence", name)
		}
	}
}

// These cuts execute actual chmod and fsync on the private inode and verify
// behavior through independent exec attempts. They are component boundaries,
// not a VM interruption or durable-journal acceptance scenario.
func TestNativeExecutableFenceActualModeAndSyncCuts(t *testing.T) {
	for _, cut := range []string{"fence-mode", "fence-sync", "restore-mode", "restore-sync"} {
		t.Run(cut, func(t *testing.T) {
			host, path, original := historicalExecutableFixture(t)
			attempt, err := prepareNativeExecutableFence(t.Context(), host, qualificationPackageCLIPath, original)
			if attempt != nil {
				defer attempt.close()
			}
			if err != nil {
				t.Fatal(err)
			}
			restoring := cut == "restore-mode" || cut == "restore-sync"
			if restoring {
				if err := attempt.commit(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := attempt.changeRestoreMode(t.Context()); err != nil {
					t.Fatal(err)
				}
				if cut == "restore-sync" {
					if err := attempt.syncRestoreMode(); err != nil {
						t.Fatal(err)
					}
				}
				if attempt.restored || !attempt.restoreAttempted || !attempt.restoreApplied {
					t.Fatal("partial restoration became settled")
				}
			} else {
				if err := attempt.changeFenceMode(t.Context()); err != nil {
					t.Fatal(err)
				}
				if cut == "fence-sync" {
					if err := attempt.syncFenceMode(); err != nil {
						t.Fatal(err)
					}
				}
				if attempt.committed || !attempt.commitAttempted || !attempt.modeApplied {
					t.Fatal("partial fence became settled")
				}
			}
			physical, err := historicalNativeFile(attempt.image.file)
			if err != nil {
				t.Fatal(err)
			}
			mode := original.Identity.Mode &^ 0111
			if restoring {
				mode = original.Identity.Mode
			}
			normalized := physical
			normalized.Identity.Mode = original.Identity.Mode
			normalized.Identity.ChangedSec = original.Identity.ChangedSec
			normalized.Identity.ChangedNS = original.Identity.ChangedNS
			if physical.Identity.Mode != mode || normalized != original {
				t.Fatal("actual partial effect exceeded its exact mode change")
			}
			if restoring {
				if err := runNativeFixtureSleep(t, host, path); !errors.Is(err, syscall.ETXTBSY) {
					t.Fatal("restored partial effect lost held writable descriptor", err)
				}
			} else {
				if err := runNativeFixtureSleep(t, host, path); !errors.Is(err, syscall.EACCES) {
					t.Fatal("partially fenced image executed", err)
				}
			}
			if err := attempt.close(); err != nil {
				t.Fatal(err)
			}
			after, err := os.Stat(path)
			if err != nil || uint32(after.Mode().Perm()) != mode&0777 {
				t.Fatal("close rewrote partial physical mode", err)
			}
			runErr := runNativeFixtureSleep(t, host, path)
			if restoring && runErr != nil {
				t.Fatal("actual restored mode was falsely described as no-exec after closure", runErr)
			}
			if !restoring && !errors.Is(runErr, syscall.EACCES) {
				t.Fatal("close silently restored incomplete fence", runErr)
			}
		})
	}
}
