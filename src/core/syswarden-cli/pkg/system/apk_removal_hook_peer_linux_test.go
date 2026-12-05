//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalHookPeerHelper(t *testing.T) {
	path := os.Getenv("SYSWARDEN_TEST_REMOVAL_HOOK_SOCKET")
	if path == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	connected, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", path)
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	conn, ok := connected.(*net.UnixConn)
	if !ok {
		t.Fatal("not a Unix packet connection")
	}
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := apkNativeHookPacket{Schema: apkRemovalHookObservationSchema, PlanSHA256: strings.Repeat("a", 64), HandoffSHA256: strings.Repeat("b", 64), Phase: "pre-commit", Status: "request"}
	kind := os.Getenv("SYSWARDEN_TEST_REMOVAL_HOOK_CASE")
	switch kind {
	case "wire-schema":
		packet.Schema = apkNativeHandoffSchema
	case "wire-plan":
		packet.PlanSHA256 = strings.Repeat("c", 64)
	case "wire-handoff":
		packet.HandoffSHA256 = strings.Repeat("d", 64)
	case "wire-phase":
		packet.Phase = "post-commit"
	case "wire-status":
		packet.Status = "continue"
	}
	if kind == "wire-oversized" {
		_, err = conn.Write(bytes.Repeat([]byte("x"), 4097))
	} else if kind != "wire-silent" {
		err = writeAPKHookPacket(conn, packet)
	}
	if err != nil {
		t.Fatal(err)
	}
	var received bytes.Buffer
	_, err = io.Copy(&received, conn)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if received.Len() != 0 {
		t.Fatal("read-only peer observation unexpectedly released the hook")
	}
}

func TestAPKRemovalHookPeerIdentityAndProposal(t *testing.T) {
	for _, kind := range []string{"valid", "native-start", "native-image", "supervisor-start", "helper-inode", "helper-digest", "wire-schema", "wire-plan", "wire-handoff", "wire-phase", "wire-status", "wire-oversized", "wire-silent"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			// Give the native fixture a supervisor with the same protected test
			// image. The Go tool that launched this suite can have another owner.
			if os.Getenv("SYSWARDEN_TEST_REMOVAL_HOOK_NATIVE") != kind {
				command := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestAPKRemovalHookPeerIdentityAndProposal$/^"+kind+"$", "-test.v") // #nosec G204 -- Fixed current executable and an exact subtest from the closed fixture table.
				command.Env = append(os.Environ(), "SYSWARDEN_TEST_REMOVAL_HOOK_NATIVE="+kind)
				if output, err := command.CombinedOutput(); err != nil || !bytes.Contains(output, []byte("--- PASS: "+t.Name()+" (")) {
					t.Fatalf("native peer fixture failed: %v\n%s", err, output)
				}
				return
			}
			self, err := observeAPKNativeProcess(ctx, os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			parent, err := observeAPKNativeProcess(ctx, os.Getppid())
			if err != nil {
				t.Fatal(err)
			}
			binding := apkRemovalHookPeerBinding{PlanSHA256: strings.Repeat("a", 64), HandoffSHA256: strings.Repeat("b", 64), Supervisor: parent, Native: self, Helper: self.Executable}
			switch kind {
			case "native-start":
				binding.Native.Start++
			case "native-image":
				binding.Native.Executable.SHA256 = strings.Repeat("0", 64)
			case "supervisor-start":
				binding.Supervisor.Start++
			case "helper-inode":
				binding.Helper.Identity.Inode++
			case "helper-digest":
				binding.Helper.SHA256 = strings.Repeat("0", 64)
			}
			socketRoot, err := os.MkdirTemp(os.TempDir(), "hp-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(socketRoot) })
			path := filepath.Join(socketRoot, "p")
			listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			raw, err := listener.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var optionErr error
			if err := raw.Control(func(fd uintptr) { optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) }); err != nil || optionErr != nil {
				t.Fatal(err, optionErr)
			}
			if err := listener.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
				t.Fatal(err)
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, executable, "-test.run=^TestAPKRemovalHookPeerHelper$") // #nosec G204 -- This exact test executable and fixed inert Unix peer entry only.
			command.Env = append(os.Environ(), "SYSWARDEN_TEST_REMOVAL_HOOK_SOCKET="+path, "SYSWARDEN_TEST_REMOVAL_HOOK_CASE="+kind)
			var diagnostics bytes.Buffer
			command.Stdout, command.Stderr = &diagnostics, &diagnostics
			release, err := startNativeRPMGuardChild(command)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			waited := false
			defer func() {
				if !waited {
					_ = command.Process.Kill()
					_ = command.Wait()
				}
			}()
			conn, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			observerContext := ctx
			if kind == "wire-silent" {
				shortContext, shortCancel := context.WithTimeout(ctx, 250*time.Millisecond)
				defer shortCancel()
				observerContext = shortContext
			}
			started := time.Now()
			observation, observedErr := observeAPKRemovalHookPeer(observerContext, conn, binding)
			if kind == "wire-silent" && (observedErr == nil || time.Since(started) > 2*time.Second) {
				t.Fatalf("blocked read did not honor cancellation promptly: %v", observedErr)
			}
			if (observedErr == nil) != (kind == "valid") {
				t.Fatalf("unexpected peer verdict: %v", observedErr)
			}
			if kind == "valid" {
				if observation.Native != self || observation.Supervisor != parent || observation.Helper.PID != command.Process.Pid || observation.Helper.ParentPID != self.PID || observation.Helper.Executable != self.Executable {
					t.Fatal("kernel peer identity not retained")
				}
			}
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
			err = command.Wait()
			waited = true
			if err != nil {
				t.Fatalf("inert peer did not close: %v: %s", err, diagnostics.String())
			}
		})
	}
}

func TestAPKRemovalHookPeerRequiresBindings(t *testing.T) {
	if _, err := observeAPKRemovalHookPeer(nil, nil, apkRemovalHookPeerBinding{}); err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
		t.Fatal("missing peer authority accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := observeAPKRemovalHookPeer(ctx, nil, apkRemovalHookPeerBinding{}); err == nil {
		t.Fatal("canceled peer authority accepted")
	}
}
