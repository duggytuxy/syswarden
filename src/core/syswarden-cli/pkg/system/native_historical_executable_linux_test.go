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

	"golang.org/x/sys/unix"
)

func historicalExecutableFixture(t *testing.T) (string, string, nativeActivationRuntimeFile) {
	t.Helper()
	host := t.TempDir()
	path := filepath.Join(host, qualificationPackageCLIPath)
	for _, parent := range []string{"opt", "opt/syswarden", "opt/syswarden/bin"} {
		directory := filepath.Join(host, parent)
		if err := os.Mkdir(directory, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
		if err := os.Chmod(directory, 0755); err != nil { // #nosec G302 -- establish exact isolated native payload ancestry under every umask
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0750); err != nil { // #nosec G306 G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator. The executable mode is required for this private process-identity fixture.
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0750); err != nil {
		t.Fatal(err)
	} // #nosec G302 -- executable test fixture
	file, err := os.Open(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	observed, err := historicalNativeFile(file)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	return host, path, observed
}

func TestNativeHistoricalExecutableFencePreservesBytesAndPersistsAfterClose(t *testing.T) {
	host, path, original := historicalExecutableFixture(t)
	var intent *nativeHistoricalExecutableIntent
	owner, err := acquireHistoricalNativeExecutable(t.Context(), host, qualificationPackageCLIPath, original, func(value nativeHistoricalExecutableIntent) error {
		if intent != nil {
			t.Fatal("duplicate intent")
		}
		intent = &value
		before, err := os.Stat(path)
		if err != nil {
			return err
		}
		if before.Mode().Perm() != 0750 {
			t.Fatal("permissions changed before durable intent")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if intent == nil || intent.Original != original || intent.FencedMode != syscall.S_IFREG|0640 || intent.Contract != nativeHistoricalExecutionFence {
		t.Fatal("incomplete durable intent")
	}
	if err := owner.Validate(false); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(path, "0").Run(); !errors.Is(err, syscall.EACCES) {
		t.Fatal("fenced original executed", err)
	} // #nosec G204 -- exact test-owned inert executable
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatal("closing custody restored execution", err)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil || apkTransitionDigest(raw) != original.SHA256 {
		t.Fatal("fence changed source bytes", err)
	}
	if err := exec.Command(path, "0").Run(); !errors.Is(err, syscall.EACCES) {
		t.Fatal("closed fence permitted original execution", err)
	} // #nosec G204 -- exact test-owned inert executable
}

func TestNativeHistoricalExecutableFenceRefusesConcurrentExecAndOpen(t *testing.T) {
	for _, name := range []string{"running", "read-handle", "intent-error", "open-at-intent", "cancel-at-intent"} {
		t.Run(name, func(t *testing.T) {
			host, path, original := historicalExecutableFixture(t)
			var child *exec.Cmd
			var held *os.File
			var err error
			if name == "running" {
				child = exec.Command(path, "30") // #nosec G204 -- exact test-owned inert executable
				if err := child.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
			}
			if name == "read-handle" {
				held, err = os.Open(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				defer held.Close()
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			intents := 0
			owner, err := acquireHistoricalNativeExecutable(ctx, host, qualificationPackageCLIPath, original, func(nativeHistoricalExecutableIntent) error {
				intents++
				switch name {
				case "intent-error":
					return errors.New("durable intent storage failure")
				case "cancel-at-intent":
					cancel()
				case "open-at-intent":
					other, openErr := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					if other != nil {
						_ = other.Close()
						t.Fatal("exclusive lease admitted another open")
					}
					if !errors.Is(openErr, syscall.EWOULDBLOCK) {
						t.Fatalf("unexpected lease-break result: %v", openErr)
					}
				}
				return nil
			})
			if err == nil || owner != nil {
				if owner != nil {
					_ = owner.Close()
				}
				t.Fatal("concurrent or interrupted fence accepted")
			}
			if (name == "running" || name == "read-handle") && intents != 0 {
				t.Fatal("busy source obtained mutation intent")
			}
			info, statErr := os.Stat(path)
			if statErr != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != original.Identity {
				t.Fatal("refused fence changed source metadata", statErr)
			}
		})
	}
}

func TestNativeHistoricalExecutableFenceRetainsUnlinkedOriginal(t *testing.T) {
	host, path, original := historicalExecutableFixture(t)
	owner, err := acquireHistoricalNativeExecutable(t.Context(), host, qualificationPackageCLIPath, original, func(nativeHistoricalExecutableIntent) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := owner.Validate(true); err == nil {
		t.Fatal("linked source accepted as replaced")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	next := path + ".candidate"
	if err := os.WriteFile(next, raw, 0750); err != nil { // #nosec G306 G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator. The executable mode is required for this private process-identity fixture.
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	if err := owner.Validate(false); err == nil {
		t.Fatal("replacement accepted before payload boundary")
	}
	if err := owner.Validate(true); err != nil {
		t.Fatal("held unlinked source lost", err)
	}
}

func TestNativeHistoricalExecutableFilesystemContractIsBounded(t *testing.T) {
	for _, kind := range []int64{unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC} {
		if !historicalNativeFilesystem(kind) {
			t.Fatalf("local contract refused: %x", kind)
		}
	}
	for _, kind := range []int64{unix.OVERLAYFS_SUPER_MAGIC, unix.NFS_SUPER_MAGIC, unix.CIFS_SUPER_MAGIC, unix.PROC_SUPER_MAGIC, 0} {
		if historicalNativeFilesystem(kind) {
			t.Fatalf("unqualified filesystem admitted: %x", kind)
		}
	}
}

func TestNativeHistoricalExecutableProbeNeverRunsSuccessfulExec(t *testing.T) {
	// A read-only descriptor deliberately lacks write exclusion. The traced
	// successful exec must be stopped and reaped without running this helper.
	host := t.TempDir()
	path := filepath.Join(host, "probe")
	raw, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0750); err != nil { // #nosec G306 G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator. The executable mode is required for this private process-identity fixture.
		t.Fatal(err)
	}
	file, err := os.Open(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := attestHistoricalNativeExecExclusion(t.Context(), file); err == nil {
		t.Fatal("successful exec became exclusion authority")
	}
}
