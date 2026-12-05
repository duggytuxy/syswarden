//go:build linux

package system

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func TestNativeHistoricalRecoveryHandlesIntentAndPermissionCrashWindows(t *testing.T) {
	for _, phase := range []string{"intent-before-chmod", "chmod-before-witness", "restored-before-closure"} {
		t.Run(phase, func(t *testing.T) {
			host, path, original := historicalExecutableFixture(t)
			var intent nativeHistoricalExecutableIntent
			owner, err := acquireHistoricalNativeExecutable(t.Context(), host, qualificationPackageCLIPath, original, func(value nativeHistoricalExecutableIntent) error {
				intent = value
				if phase == "intent-before-chmod" {
					return errors.New("simulated durable-intent interruption")
				}
				return nil
			})
			if phase == "intent-before-chmod" {
				if err == nil || owner != nil {
					t.Fatal("interruption not retained")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if phase == "restored-before-closure" {
					if err := owner.restoreOriginalPermissions(); err != nil {
						t.Fatal(err)
					}
				}
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			recovery, err := openNativeHistoricalRestorationAt(t.Context(), host, intent)
			if err != nil {
				t.Fatal(err)
			}
			inspected, err := os.Stat(path)
			if err != nil || apkTransitionStat(inspected.Sys().(*syscall.Stat_t)) != apkTransitionStat(before.Sys().(*syscall.Stat_t)) {
				t.Fatal("recovery inspection mutated source", err)
			}
			if err := recovery.restoreOriginalPermissions(); err != nil {
				t.Fatal(err)
			}
			restored := recovery.fenced
			if restored.Identity.Mode != original.Identity.Mode || restored.SHA256 != original.SHA256 || restored.Identity.Inode != original.Identity.Inode {
				t.Fatal("source identity not restored")
			}
			if err := exec.Command(path, "0").Run(); !errors.Is(err, syscall.ETXTBSY) {
				t.Fatal("restored source escaped retained exclusion", err)
			} // #nosec G204 -- exact inert test ELF
			if err := recovery.restoreOriginalPermissions(); err != nil || recovery.fenced != restored {
				t.Fatal("restoration retry changed identity", err)
			}
			if err := recovery.Close(); err != nil {
				t.Fatal(err)
			}
			if err := exec.Command(path, "0").Run(); err != nil {
				t.Fatal("completed source restoration did not restore execution", err)
			} // #nosec G204 -- exact inert test ELF
		})
	}
}

func TestNativeHistoricalRecoveryPreservesChangedSource(t *testing.T) {
	for _, change := range []string{"mode", "bytes", "inode", "hardlink", "symlink"} {
		t.Run(change, func(t *testing.T) {
			host, path, original := historicalExecutableFixture(t)
			var intent nativeHistoricalExecutableIntent
			owner, err := acquireHistoricalNativeExecutable(t.Context(), host, qualificationPackageCLIPath, original, func(value nativeHistoricalExecutableIntent) error { intent = value; return nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "mode":
				err = os.Chmod(path, 0600)
			case "bytes":
				err = os.WriteFile(path, []byte("modified"), 0640) // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			case "hardlink":
				err = os.Link(path, path+".other")
			case "inode":
				raw, readErr := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if readErr != nil {
					t.Fatal(readErr)
				}
				err = os.WriteFile(path+".other", raw, 0640) // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err == nil {
					err = os.Rename(path+".other", path)
				}
			case "symlink":
				err = os.Rename(path, path+".other")
				if err == nil {
					err = os.Symlink(path+".other", path)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			recovery, err := openNativeHistoricalRestorationAt(t.Context(), host, intent)
			if err == nil || recovery != nil {
				if recovery != nil {
					_ = recovery.Close()
				}
				t.Fatal("changed source adopted")
			}
			after, err := os.Lstat(path)
			if err != nil || apkTransitionStat(after.Sys().(*syscall.Stat_t)) != apkTransitionStat(before.Sys().(*syscall.Stat_t)) {
				t.Fatal("refusal modified source", err)
			}
		})
	}
}
