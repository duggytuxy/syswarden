//go:build linux

package system

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Keep the controlled exec on the startup thread. A Go test goroutine
// can run on a different thread, in which case Linux retires the original
// leader during exec. The observer must still reject non-live stat records.
func init() {
	if len(os.Args) != 2 || os.Args[1] != "-test.run=^TestNativeUpdateInstallerExecChild$" ||
		os.Getenv("SYSWARDEN_TEST_NATIVE_EXEC") != "1" {
		return
	}
	runtime.LockOSThread()
	if syscall.Gettid() != os.Getpid() {
		os.Exit(76)
	}
	gate := os.NewFile(3, "controlled-exec")
	var token [1]byte
	if _, err := io.ReadFull(gate, token[:]); err != nil || token[0] != 'x' {
		os.Exit(71)
	}
	if err := gate.Close(); err != nil {
		os.Exit(75)
	}
	target := os.Getenv("SYSWARDEN_TEST_NATIVE_TARGET")
	if !filepath.IsAbs(target) {
		os.Exit(72)
	}
	if err := syscall.Exec(target, []string{target, "120"}, []string{"LC_ALL=C"}); err != nil { // #nosec G204 G702 -- The guarded child requires the parent pipe token before executing its private /usr/bin/sleep copy with a fixed duration.
		os.Exit(73)
	}
	os.Exit(74)
}

func nativeUpdateExecCommand(t *testing.T, reader *os.File, target string) *exec.Cmd {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestNativeUpdateInstallerExecChild$") // #nosec G204 -- Execute the current test binary with a fixed helper entry and the private parent pipe, without a shell.
	child.Env = append(os.Environ(), "SYSWARDEN_TEST_NATIVE_EXEC=1", "SYSWARDEN_TEST_NATIVE_TARGET="+target)
	child.ExtraFiles = []*os.File{reader}
	return child
}

// A child that reaches the testing harness missed the guarded startup path.
// The parent also requires an explicit refusal for a wrong pipe token.
func TestNativeUpdateInstallerExecChild(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_NATIVE_EXEC") == "1" {
		t.Fatal("controlled exec missed startup guard")
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	defer func() { _ = writer.Close() }()
	if _, err := writer.Write([]byte("!")); err != nil {
		t.Fatal(err)
	}
	child := nativeUpdateExecCommand(t, reader, "")
	var exited *exec.ExitError
	if err := child.Run(); !errors.As(err, &exited) || exited.ExitCode() != 71 {
		t.Fatal("invalid token did not stop the child before target selection", err)
	}
}

func nativeInstallerFixture(t *testing.T) (*nativeUpdateInstallerCustody, apkNativeProcess) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "installer")
	raw, err := os.ReadFile("/usr/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0750); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0750); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	held, err := holdNativeUpdateInstaller(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := held.Close(); err != nil {
			t.Error(err)
		}
	})
	coordinator, err := observeAPKNativeProcess(t.Context(), os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	return held, coordinator
}
func TestNativeUpdateInstallerWaitsForExactSameChildELFTransition(t *testing.T) {
	held, coordinator := nativeInstallerFixture(t)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
		if err := writer.Close(); err != nil {
			t.Error(err)
		}
	}()
	child := nativeUpdateExecCommand(t, reader, held.path)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := child.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Error(err)
		}
		var exited *exec.ExitError
		if err := child.Wait(); err != nil && !errors.As(err, &exited) {
			t.Error(err)
		}
	}()
	initial, err := observeAPKNativeProcess(t.Context(), child.Process.Pid)
	if err != nil || initial.Executable != coordinator.Executable {
		t.Fatal("controlled original child image missing", err)
	}
	sent := false
	observe := func(ctx context.Context, pid int) (apkNativeProcess, error) {
		value, e := observeAPKNativeProcess(ctx, pid)
		if !sent && e == nil && value.Executable == coordinator.Executable {
			sent = true
			_, e = writer.Write([]byte("x"))
		}
		return value, e
	}
	ready, err := waitNativeUpdateInstallerWith(t.Context(), child.Process.Pid, coordinator, held, observe, nativeUpdateExecReadyLimit)
	if err != nil || !sent || ready.PID != initial.PID || ready.Start != initial.Start || ready.ParentPID != initial.ParentPID || ready.Executable != held.expected {
		t.Fatal("exact ELF transition not established", err)
	}
}
func TestNativeUpdateInstallerReadinessRefusesIdentityImageAndPathDrift(t *testing.T) {
	for _, scenario := range []string{"pid", "parent", "start", "foreign-image", "missing", "installer-bytes", "installer-inode", "installer-parent", "timeout", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			held, coordinator := nativeInstallerFixture(t)
			pid := coordinator.PID + 100000
			first := apkNativeProcess{PID: pid, ParentPID: coordinator.PID, Start: 123, Executable: coordinator.Executable}
			calls := 0
			ctx := t.Context()
			cancel := func() {}
			if scenario == "cancel" {
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			defer cancel()
			observe := func(context.Context, int) (apkNativeProcess, error) {
				calls++
				current := first
				if calls == 1 && scenario != "missing" {
					return current, nil
				}
				current.Executable = held.expected
				switch scenario {
				case "pid":
					current.PID++
				case "parent":
					current.ParentPID++
				case "start":
					current.Start++
				case "foreign-image":
					current.Executable.SHA256 = "unrelated"
				case "missing":
					return apkNativeProcess{}, os.ErrNotExist
				case "installer-bytes":
					if err := os.WriteFile(held.path, []byte("altered executable"), 0750); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
						t.Fatal(err)
					}
				case "installer-inode":
					raw, err := os.ReadFile(held.path)
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(held.path+".new", raw, 0750); err != nil { // #nosec G306 G703 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario. This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						t.Fatal(err)
					}
					if err = os.Rename(held.path+".new", held.path); err != nil {
						t.Fatal(err)
					}
				case "installer-parent":
					parent := filepath.Dir(held.path)
					if err := os.Rename(parent, parent+".old"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(parent, 0700); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := os.RemoveAll(parent); err != nil {
							t.Error(err)
						}
						if err := os.Rename(parent+".old", parent); err != nil {
							t.Error(err)
						}
					})
				case "timeout":
					current = first
				}
				return current, nil
			}
			limit := nativeUpdateExecReadyLimit
			if scenario == "timeout" {
				limit = 25 * time.Millisecond
			}
			_, err := waitNativeUpdateInstallerWith(ctx, pid, coordinator, held, observe, limit)
			if err == nil {
				t.Fatal("changed or incomplete child authorized native hooks")
			}
			if scenario != "missing" && scenario != "cancel" && calls < 2 {
				t.Fatalf("refusal preceded intended mutation: calls=%d err=%v", calls, err)
			}
			expected := ""
			switch scenario {
			case "pid", "parent", "start":
				expected = "native child identity changed"
			case "foreign-image":
				expected = "unrelated executable"
			case "installer-bytes", "installer-inode":
				expected = "selected native installer bytes or metadata changed"
			case "installer-parent":
				expected = "selected native installer parent changed"
			}
			if expected != "" && !strings.Contains(err.Error(), expected) {
				t.Fatalf("wrong refusal for %s: %v", scenario, err)
			}
			if scenario == "missing" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if scenario == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if scenario == "missing" && calls != 1 {
				t.Fatal("missing process was retried")
			}
			if scenario == "timeout" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
			if scenario == "cancel" && calls != 0 {
				t.Fatal("cancelled readiness observed child")
			}
		})
	}
}
