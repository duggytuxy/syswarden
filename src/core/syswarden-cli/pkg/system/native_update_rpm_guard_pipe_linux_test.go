//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const nativeRPMGuardPipeTestMode = "SYSWARDEN_TEST_RPM_GUARD_PIPE"

func TestNativeRPMGuardInheritedPipeHelper(t *testing.T) {
	mode := os.Getenv(nativeRPMGuardPipeTestMode)
	if mode == "" {
		return
	}
	if mode == "wrong-direction" || mode == "regular-file" {
		file, err := nativeRPMGuardPipe(3, mode == "wrong-direction")
		if err == nil || file != nil {
			t.Fatal("invalid inherited descriptor was admitted")
		}
		if _, err := unix.FcntlInt(3, unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatal("rejected owned descriptor remained open")
		}
		return
	}
	read, err := nativeRPMGuardPipe(3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	write, err := nativeRPMGuardPipe(4, true)
	if err != nil {
		t.Fatal(err)
	}
	defer write.Close()
	for _, file := range []*os.File{read, write} {
		flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("control pipe would remain open at native exec")
		}
	}
	if err := read.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("inherited authorization deadline: %v", err)
	}
	if err := write.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("inherited readiness deadline: %v", err)
	}
	switch mode {
	case "read-deadline":
		var one [1]byte
		if _, err := read.Read(one[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("authorization did not time out: %v", err)
		}
	case "write-deadline":
		if _, err := write.Write(make([]byte, 2<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("readiness did not time out: %v", err)
		}
	case "frame":
		if err := read.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var frame struct{ Nonce string }
		if err := readNativeRPMGuardFrame(read, &frame); err != nil || frame.Nonce != "single-use-fixture" {
			t.Fatalf("inherited frame changed: %v", err)
		}
	default:
		t.Fatal("unknown pipe fixture")
	}
}

func TestNativeRPMGuardInheritedPipeDeadlines(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"read-deadline", "write-deadline", "frame", "wrong-direction", "regular-file"} {
		t.Run(mode, func(t *testing.T) {
			input, heldWriter, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			defer heldWriter.Close()
			heldReader, output, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer heldReader.Close()
			defer output.Close()
			if mode == "regular-file" {
				input, err = os.CreateTemp(t.TempDir(), "not-a-pipe")
				if err != nil {
					t.Fatal(err)
				}
				defer input.Close()
			}
			if mode == "frame" {
				if _, err := io.WriteString(heldWriter, "{\"Nonce\":\"single-use-fixture\"}\n"); err != nil {
					t.Fatal(err)
				}
				if err := heldWriter.Close(); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, self, "-test.run=^TestNativeRPMGuardInheritedPipeHelper$") // #nosec G204 -- This exact test executable and fixed helper entry only.
			for _, item := range os.Environ() {
				if !strings.HasPrefix(item, nativeRPMGuardPipeTestMode+"=") {
					command.Env = append(command.Env, item)
				}
			}
			command.Env = append(command.Env, nativeRPMGuardPipeTestMode+"="+mode)
			command.ExtraFiles = []*os.File{input, output}
			var diagnostic bytes.Buffer
			command.Stdout, command.Stderr = &diagnostic, &diagnostic
			if err := command.Run(); err != nil {
				t.Fatalf("inherited pipe fixture: %v\n%s", err, diagnostic.String())
			}
		})
	}
}
