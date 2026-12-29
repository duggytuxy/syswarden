//go:build linux

package system

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// This inert child must expose exact native-style argv, which the Go testing
// flag parser would otherwise reject. Only this test-only marker selects it.
// It writes one fixed line and waits on an inherited pipe; it invokes no APK.
func init() {
	if os.Getenv("SYSWARDEN_TEST_APK_OUTPUT_CHILD") != "inert-output-v1" || len(os.Args) < 1 || os.Args[0] != "/sbin/apk" {
		return
	}
	if n, err := syscall.Write(1, []byte("retained native output\n")); err != nil || n != len("retained native output\n") {
		os.Exit(81)
	}
	if n, err := syscall.Write(4, []byte{1}); err != nil || n != 1 {
		os.Exit(82)
	}
	var data [1]byte
	if _, err := syscall.Read(3, data[:]); err != nil {
		os.Exit(83)
	}
	os.Exit(0)
}

func TestAPKRemovalOutputBindsActualDescriptorAndProcess(t *testing.T) {
	for _, kind := range []string{"valid-base", "valid-full", "wrong-start", "wrong-image", "wrong-command", "foreign-output", "writeable-retained", "public-output", "linked-output", "empty-output", "oversized-output", "pipe-stdout", "cancelled", "nil-context", "nil-file", "wrong-package"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			selected := "syswarden-base"
			if kind == "valid-full" {
				selected = "syswarden"
			}
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			path := "output"
			writer, err := root.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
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
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, executable) // #nosec G204 -- Exact current test executable, fixed inert init entry and arguments only.
			command.Args = []string{"/sbin/apk", "--no-network", "--interactive", "-v", "del", selected}
			if kind == "wrong-command" {
				command.Args[4] = "add"
			}
			command.Env = append(os.Environ(), "SYSWARDEN_TEST_APK_OUTPUT_CHILD=inert-output-v1")
			command.ExtraFiles = []*os.File{gate, signal}
			command.Stdout = writer
			var diagnostics bytes.Buffer
			command.Stderr = &diagnostics
			if kind == "pipe-stdout" {
				reader, pipe, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer reader.Close()
				defer pipe.Close()
				command.Stdout = pipe
				if _, err := writer.WriteString("retained native output\n"); err != nil {
					t.Fatal(err)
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
				t.Fatal("inert output child did not become ready", err)
			}
			process, err := observeAPKNativeProcess(ctx, command.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "wrong-start":
				process.Start++
			case "wrong-image":
				process.Executable.SHA256 = strings.Repeat("0", 64)
			case "foreign-output":
				path += ".foreign"
				if err := root.WriteFile(path, []byte("retained native output\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "public-output":
				if err := writer.Chmod(0644); err != nil { // #nosec G302 -- [0644] Make the bound output publicly readable to exercise the public output refusal.
					t.Fatal(err)
				}
			case "linked-output":
				if err := root.Link(path, path+".second"); err != nil {
					t.Fatal(err)
				}
			case "empty-output":
				if err := writer.Truncate(0); err != nil {
					t.Fatal(err)
				}
			case "oversized-output":
				if err := writer.Truncate(1<<20 + 1); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			case "wrong-package":
				selected = "foreign"
			}
			flags := os.O_RDONLY
			if kind == "writeable-retained" {
				flags = os.O_RDWR
			}
			retained, err := root.OpenFile(path, flags, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer retained.Close()
			before, err := retained.Seek(7, io.SeekStart)
			if err != nil {
				t.Fatal(err)
			}
			observeContext := ctx
			if kind == "nil-context" {
				observeContext = nil
			}
			input := retained
			if kind == "nil-file" {
				input = nil
			}
			observation, data, observedErr := observeAPKRemovalOutput(observeContext, input, process, selected)
			valid := strings.HasPrefix(kind, "valid-")
			if (observedErr == nil) != valid {
				t.Fatalf("unexpected live output verdict: %v", observedErr)
			}
			if valid && (string(data) != "retained native output\n" || observation.Native != process || observation.SHA256 != apkTransitionDigest(data)) {
				t.Fatal("actual output was not bound to its native process")
			}
			after, err := retained.Seek(0, io.SeekCurrent)
			if err != nil || before != after {
				t.Fatal("output observation changed the caller offset", err)
			}
			if err := release.Close(); err != nil {
				t.Fatal(err)
			}
			err = command.Wait()
			waited = true
			if err != nil && kind != "cancelled" {
				t.Fatalf("inert child failed: %v %s", err, diagnostics.String())
			}
		})
	}
}
