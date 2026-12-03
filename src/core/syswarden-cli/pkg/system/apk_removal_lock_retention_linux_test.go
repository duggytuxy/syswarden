//go:build linux

package system

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalLockRetentionHelper(t *testing.T) {
	host := os.Getenv("SYSWARDEN_TEST_APK_LOCK_RETENTION_HOST")
	if host == "" {
		return
	}
	lock, err := openAPKDatabaseLock(t.Context(), host, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(os.Stdout, "ready"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(os.Stdin)
	for {
		line, err := reader.ReadString('\n')
		if errors.Is(err, io.EOF) {
			os.Exit(0)
		}
		if err != nil {
			t.Fatal(err)
		}
		switch line {
		case "exit\n":
			os.Exit(0)
		case "unlock\n":
			if err := lock.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintln(os.Stdout, "unlocked"); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("unknown fixture action")
		}
	}
}

func apkLockRetentionFixture(t *testing.T) (string, apkNativeProcess, *apkDatabaseLockProposal, *exec.Cmd, io.WriteCloser, *bufio.Reader, *bool) {
	t.Helper()
	host := t.TempDir()
	if err := os.MkdirAll(filepath.Join(host, "lib/apk/db"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, "lib/apk/db/lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	proposal, err := captureAPKDatabaseLock(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalLockRetentionHelper$") // #nosec G204 -- Exact current test binary and fixed inert file-lock helper.
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "SYSWARDEN_TEST_APK_LOCK_RETENTION_HOST=") {
			command.Env = append(command.Env, value)
		}
	}
	command.Env = append(command.Env, "SYSWARDEN_TEST_APK_LOCK_RETENTION_HOST="+host)
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	waited := new(bool)
	t.Cleanup(func() {
		_ = input.Close()
		if !*waited {
			if err := command.Wait(); err != nil {
				t.Errorf("inert lock helper failed: %v: %s", err, diagnostics.String())
			}
		}
	})
	reader := bufio.NewReader(output)
	line, err := reader.ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatal("helper not ready", line, err)
	}
	native, err := observeAPKNativeProcess(t.Context(), command.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	return host, native, proposal, command, input, reader, waited
}

func apkLockRetentionConflict(t *testing.T, host string, want bool) {
	t.Helper()
	file, err := openSystemTestFileAt(host, "lib/apk/db/lock", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	} // #nosec G304 -- Fixed lock name under the test-owned temporary root.
	defer file.Close()
	err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if want && !errors.Is(err, unix.EWOULDBLOCK) || !want && err != nil {
		t.Fatal("unexpected independent lock conflict", err, "wanted", want)
	}
}

func TestAPKRemovalLockRetentionClosesOnlyItsOwnReference(t *testing.T) {
	host, native, proposal, _, _, _, _ := apkLockRetentionFixture(t)
	retained, proof, err := retainAPKRemovalNativeLock(t.Context(), host, native, proposal)
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		t.Skip("host does not permit owned-child descriptor duplication")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = retained.Close() })
	if proof.Native != native || proof.Lock != proposal.Lock {
		t.Fatal("retained reference lost original binding")
	}
	if err := retained.Close(); err != nil {
		t.Fatal(err)
	}
	apkLockRetentionConflict(t, host, true)
}

func TestAPKRemovalLockRetentionChildExitAndExplicitUnlockDiffer(t *testing.T) {
	for _, mode := range []string{"exit", "unlock"} {
		t.Run(mode, func(t *testing.T) {
			host, native, proposal, command, input, reader, waited := apkLockRetentionFixture(t)
			retained, _, err := retainAPKRemovalNativeLock(t.Context(), host, native, proposal)
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				t.Skip("host does not permit owned-child descriptor duplication")
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = retained.Close() })
			if _, err := fmt.Fprintln(input, mode); err != nil {
				t.Fatal(err)
			}
			if mode == "unlock" {
				line, err := reader.ReadString('\n')
				if err != nil || line != "unlocked\n" {
					t.Fatal(line, err)
				}
				apkLockRetentionConflict(t, host, false)
				if _, err := fmt.Fprintln(input, "exit"); err != nil {
					t.Fatal(err)
				}
			}
			err = command.Wait()
			*waited = true
			if err != nil {
				t.Fatal(err)
			}
			apkLockRetentionConflict(t, host, mode == "exit")
			if err := retained.Close(); err != nil {
				t.Fatal(err)
			}
			apkLockRetentionConflict(t, host, false)
		})
	}
}

func TestAPKRemovalLockRetentionRejectsForeignAuthority(t *testing.T) {
	host, native, proposal, _, _, _, _ := apkLockRetentionFixture(t)
	for _, change := range []string{"parent", "generation", "inode", "nil-context", "canceled"} {
		t.Run(change, func(t *testing.T) {
			changed := native
			lock := *proposal
			ctx := t.Context()
			switch change {
			case "parent":
				changed.ParentPID++
			case "generation":
				changed.Start++
			case "inode":
				lock.Lock.Inode++
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			retained, _, err := retainAPKRemovalNativeLock(ctx, host, changed, &lock)
			if retained != nil {
				if closeErr := retained.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				t.Fatal("foreign authority returned a native descriptor")
			}
			if err == nil {
				t.Fatal("foreign authority accepted")
			}
			apkLockRetentionConflict(t, host, true)
		})
	}
}
