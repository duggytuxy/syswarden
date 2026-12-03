//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The exact test marker selects an inert child before Go flag parsing. It uses
// native-style argv, writes fixed bytes to both diagnostic descriptors and waits
// on an inherited pipe. It runs no APK command and grants no product authority.
func init() {
	if os.Getenv("SYSWARDEN_TEST_APK_GUARDED_OUTPUT_CHILD") != "inert-guarded-output-v1" || len(os.Args) == 0 || os.Args[0] != "/sbin/apk" {
		return
	}
	if os.Getenv("SYSWARDEN_TEST_APK_GUARDED_OUTPUT_EMPTY") != "1" {
		for _, output := range []struct {
			fd  int
			raw string
		}{{1, "guarded native stdout\n"}, {2, "guarded native stderr\n"}} {
			if n, err := syscall.Write(output.fd, []byte(output.raw)); err != nil || n != len(output.raw) {
				os.Exit(81)
			}
		}
	}
	if n, err := syscall.Write(4, []byte{1}); err != nil || n != 1 {
		os.Exit(82)
	}
	var gate [1]byte
	if _, err := syscall.Read(3, gate[:]); err != nil {
		os.Exit(83)
	}
	os.Exit(0)
}

func TestAPKRemovalGuardedOutputBindsActualDiagnosticsAndNative(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	for _, kind := range []string{"valid-base", "valid-full", "missing-repositories", "foreign-repositories", "wrong-start", "wrong-image", "legacy-command", "wrong-command", "wrong-package", "copied-owner", "nil-owner", "no-family", "wrong-family", "closed-family", "foreign-stdout", "foreign-stderr", "nonappend-stdout", "nonappend-stderr", "empty-output", "oversized-output", "cancelled", "nil-context", "unbounded-context", "exited-native"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			parent, err := observeAPKNativeProcess(ctx, os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			repositories, err := newAPKRemovalEmptyRepositories(ctx, parent)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cleanup, finish := context.WithTimeout(context.Background(), time.Second)
				defer finish()
				if err := repositories.CloseAfterReaping(cleanup); err != nil {
					t.Error(err)
				}
			}()
			d, err := newAPKRemovalDiagnostics(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				// The inert child is reaped by the later registered defer before
				// detaching this test-only controller. No live family is closed.
				d.family = nil
				cleanup, stop := context.WithTimeout(context.Background(), time.Second)
				defer stop()
				if err := d.CloseAfterReaping(cleanup); err != nil {
					t.Error(err)
				}
			}()
			gate, release, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Close()
			defer release.Close()
			ready, signal, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer ready.Close()
			defer signal.Close()
			selected := "syswarden-base"
			if kind == "valid-full" {
				selected = "syswarden"
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, executable) // #nosec G204 -- Exact current test executable with a fixed inert init marker, no APK execution.
			command.Args, err = apkRemovalStoppedNativeArguments(selected)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "legacy-command" {
				command.Args, err = apkRemovalNativeArguments(selected)
				if err != nil {
					t.Fatal(err)
				}
			}
			if kind == "wrong-command" {
				command.Args[len(command.Args)-2] = "add"
			}
			command.Env = append(os.Environ(), "SYSWARDEN_TEST_APK_GUARDED_OUTPUT_CHILD=inert-guarded-output-v1")
			if kind == "empty-output" {
				command.Env = append(command.Env, "SYSWARDEN_TEST_APK_GUARDED_OUTPUT_EMPTY=1")
			}
			inherited := repositories.read
			if kind == "foreign-repositories" {
				foreign, err := newAPKRemovalEmptyRepositories(ctx, parent)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := foreign.CloseAfterReaping(context.Background()); err != nil {
						t.Error(err)
					}
				}()
				inherited = foreign.read
			}
			if kind == "missing-repositories" {
				inherited = nil
			}
			command.ExtraFiles = []*os.File{gate, signal, nil, nil, nil, inherited}
			command.Stdout, command.Stderr = d.write, d.write
			if kind == "foreign-stdout" || kind == "foreign-stderr" {
				foreign, err := os.CreateTemp(t.TempDir(), "foreign-output-")
				if err != nil {
					t.Fatal(err)
				}
				defer foreign.Close()
				if kind == "foreign-stdout" {
					command.Stdout = foreign
				} else {
					command.Stderr = foreign
				}
			}
			if kind == "nonappend-stdout" || kind == "nonappend-stderr" {
				fd, err := unix.Open("/proc/self/fd/"+strconv.Itoa(int(d.write.Fd())), unix.O_WRONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				nonappend := os.NewFile(uintptr(fd), "test-same-inode-without-append")
				defer nonappend.Close()
				if kind == "nonappend-stdout" {
					command.Stdout = nonappend
				} else {
					command.Stderr = nonappend
				}
			}
			join, err := startNativeRPMGuardChild(command)
			if err != nil {
				t.Fatal(err)
			}
			defer join()
			waited := false
			defer func() {
				if !waited {
					_ = command.Process.Kill()
					_ = command.Wait()
				}
			}()
			if err := ready.SetReadDeadline(time.Now().Add(6 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var notification [1]byte
			if _, err := io.ReadFull(ready, notification[:]); err != nil || notification[0] != 1 {
				t.Fatal("inert guarded output child did not become ready", err)
			}
			native, err := observeAPKNativeProcess(ctx, command.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			d.family = &apkRemovalFamilyController{PID: native.PID, done: make(chan struct{})}
			family := d.family
			boundary := &apkRemovalFamilyLockBoundary{family: family, supervisor: parent, native: native, repositories: repositories, diagnostics: d}
			boundary.owner, family.lockBoundary, repositories.family = boundary, boundary, family
			// Deferred child cleanup runs before the repository owner closes.
			// This synthetic controller is not an owner of the live child.
			defer func() { repositories.family = nil }()
			pidfd, err := unix.PidfdOpen(native.PID, 0)
			if err != nil {
				t.Fatal(err)
			}
			handle := os.NewFile(uintptr(pidfd), "original-guarded-output-test-child")
			defer handle.Close()
			input, observeContext := d, ctx
			switch kind {
			case "wrong-start":
				native.Start++
			case "wrong-image":
				native.Executable.SHA256 = strings.Repeat("0", 64)
			case "wrong-package":
				selected = "foreign"
			case "copied-owner":
				copy := *d
				input = &copy
			case "nil-owner":
				input = nil
			case "no-family":
				d.family = nil
			case "wrong-family":
				d.family.PID++
			case "closed-family":
				close(d.family.done)
			case "oversized-output":
				if _, err := d.write.Write(bytes.Repeat([]byte{'x'}, apkRemovalDiagnosticsLimit+1)); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			case "nil-context":
				observeContext = nil
			case "unbounded-context":
				observeContext = context.Background()
			case "exited-native":
				if err := release.Close(); err != nil {
					t.Fatal(err)
				}
				err = command.Wait()
				waited = true
				if err != nil {
					t.Fatal(err)
				}
			}
			before, err := d.read.Seek(7, io.SeekStart)
			if err != nil {
				t.Fatal(err)
			}
			observation, raw, observedErr := observeAPKRemovalGuardedOutput(observeContext, input, native, handle, selected)
			valid := strings.HasPrefix(kind, "valid-")
			if (observedErr == nil) != valid {
				t.Fatalf("unexpected guarded output verdict: %v", observedErr)
			}
			if valid && (string(raw) != "guarded native stdout\nguarded native stderr\n" || observation.Native != native || observation.SHA256 != apkTransitionDigest(raw) || observation.Output.Links != 0 || observation.Output.Size != int64(len(raw))) {
				t.Fatal("guarded output lost its original native or anonymous diagnostic binding")
			}
			if !valid && (raw != nil || observation != (apkRemovalOutputObservation{})) {
				t.Fatal("failed guarded observation returned usable output evidence")
			}
			after, err := d.read.Seek(0, io.SeekCurrent)
			if err != nil || before != after {
				t.Fatal("guarded observation changed the independent read offset", err)
			}
			if !waited {
				if err := release.Close(); err != nil {
					t.Fatal(err)
				}
				err = command.Wait()
				waited = true
				if err != nil && kind != "cancelled" {
					t.Fatal("inert guarded output child failed", err)
				}
			}
		})
	}
}
