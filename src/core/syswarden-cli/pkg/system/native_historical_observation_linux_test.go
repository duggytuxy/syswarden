//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func historicalObservationFixture(t *testing.T) (string, string, nativeActivationRuntimeFile, map[string]string) {
	t.Helper()
	host, cli, original := historicalExecutableFixture(t)
	raw, err := os.ReadFile(cli) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{"bin/syswarden-cli": original.SHA256}
	for _, name := range []string{"bin/syswarden-core", "bin/syswarden-tui", "signatures.json"} {
		content, mode := raw, os.FileMode(0750)
		if name == "signatures.json" {
			content, mode = []byte("{\"fixture\":true}\n"), 0640
		}
		if err := os.WriteFile(filepath.Join(host, "opt/syswarden", name), content, mode); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(host, "opt/syswarden", name), mode); err != nil {
			t.Fatal(err)
		}
		expected[name] = apkTransitionDigest(content)
	}
	return host, cli, original, expected
}

func TestNativeHistoricalObservationRequiresExactLiveCapability(t *testing.T) {
	host, cli, original, expected := historicalObservationFixture(t)
	before, err := captureNativeActivationRuntime(t.Context(), filepath.Dir(cli), os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := captureAPKOriginalPayloadProposalAt(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := acquireHistoricalNativeExecutable(t.Context(), host, qualificationPackageCLIPath, original, func(nativeHistoricalExecutableIntent) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	ctx := withHistoricalNativeObservation(t.Context(), owner)
	if root, file, _, err := openInstalledQualificationBinary(cli, os.Geteuid()); err == nil {
		if cleanupErr := file.Close(); cleanupErr != nil {
			t.Error("private fixture cleanup:", cleanupErr)
		}
		if cleanupErr := root.Close(); cleanupErr != nil {
			t.Error("private fixture cleanup:", cleanupErr)
		}
		t.Fatal("ordinary installed version inspection accepted a fenced source")
	}
	directory, err := openExistingPinnedServiceDirectory(filepath.Join(host, "opt/syswarden"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := closeAPKExecutionDirectory(directory); err != nil {
			t.Error(err)
		}
	}()
	if _, err := inspectBoundPayload(directory, expected, true); err == nil {
		t.Fatal("ordinary removal accepted fenced payload")
	}
	if _, err := captureNativeActivationRuntime(t.Context(), filepath.Dir(cli), os.Geteuid()); err == nil {
		t.Fatal("unrelated context accepted fence")
	}
	actual, err := captureNativeActivationRuntime(ctx, filepath.Dir(cli), os.Geteuid())
	if err != nil || actual != before {
		t.Fatal("live observation lost original exact identity", err)
	}
	current, err := captureAPKOriginalPayloadProposalAt(ctx, host)
	if err != nil || !reflect.DeepEqual(current, proposal) {
		t.Fatal("original runtime evidence changed under exact mode fence", err)
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	payload, _, err := apkLauncherReadFile(ctx, root, qualificationPackageCLIPath, maximumStandalonePayloadBytes, syscall.S_IFREG|0750, false)
	if err != nil || payload.Identity != original.Identity || payload.SHA256 != original.SHA256 {
		t.Fatal("launcher source evidence lost exact original binding", err)
	}
	physical, err := os.Stat(cli)
	if err != nil || physical.Mode().Perm() != 0640 {
		t.Fatal("inspection modified persistent fence", err)
	}
	other, otherCLI, _, _ := historicalObservationFixture(t)
	_ = other
	if err := os.Chmod(otherCLI, 0640); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if root, file, _, err := openInstalledQualificationBinaryWithHistorical(ctx, otherCLI, os.Geteuid()); err == nil {
		if cleanupErr := file.Close(); cleanupErr != nil {
			t.Error("private fixture cleanup:", cleanupErr)
		}
		if cleanupErr := root.Close(); cleanupErr != nil {
			t.Error("private fixture cleanup:", cleanupErr)
		}
		t.Fatal("historical capability escaped its exact host and inode")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := captureNativeActivationRuntime(cancelled, filepath.Dir(cli), os.Geteuid()); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled capability accepted", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := captureNativeActivationRuntime(ctx, filepath.Dir(cli), os.Geteuid()); err == nil {
		t.Fatal("closed owner retained permission exception")
	}
}

func TestNativeHistoricalObservationRejectsLateHeldInodeSubstitution(t *testing.T) {
	for _, mutation := range []string{"replace-fenced", "restore-mode", "edit-held", "symlink", "hardlink"} {
		t.Run(mutation, func(t *testing.T) {
			host, cli, original, _ := historicalObservationFixture(t)
			owner, err := acquireHistoricalNativeExecutable(t.Context(), host, qualificationPackageCLIPath, original, func(nativeHistoricalExecutableIntent) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			ctx := withHistoricalNativeObservation(t.Context(), owner)
			_, err = captureNativeActivationRuntimeWith(ctx, filepath.Dir(cli), os.Geteuid(), func(name string) error {
				if name != "syswarden-core" {
					return nil
				}
				switch mutation {
				case "replace-fenced":
					raw, err := os.ReadFile(cli) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					if err != nil {
						return err
					}
					if err = os.Remove(cli); err != nil {
						return err
					}
					return os.WriteFile(cli, raw, 0640) // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				case "restore-mode":
					return os.Chmod(cli, 0750) // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				case "edit-held":
					_, err := owner.file.WriteAt([]byte("changed"), 8)
					return err
				case "symlink":
					if err := os.Rename(cli, cli+".saved"); err != nil {
						return err
					}
					return os.Symlink(cli+".saved", cli)
				case "hardlink":
					return os.Link(cli, cli+".alias")
				}
				return nil
			})
			if err == nil {
				t.Fatal("late physical source substitution survived complete paired observation")
			}
		})
	}
}
