//go:build linux

package cronstate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPrivateCronUnprivilegedHelper(t *testing.T) {
	root := os.Getenv("SYSWARDEN_CRON_LOCK_UNPRIVILEGED_HELPER")
	if root == "" {
		return
	}
	if os.Geteuid() == 0 {
		t.Fatal("unprivileged helper retained root")
	}
	directory, err := os.Open(filepath.Join(root, DefaultDirectoryPath)) // #nosec G304 G703 -- Read-only access to the parent-created private fixture in the explicitly guarded unprivileged test child.
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err = syscall.Flock(int(directory.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(root, WriterLockRelativePath)
	file, err := os.Open(lockPath) // #nosec G304 G703 -- Attempted access to the parent-created private lock tests that the unprivileged child cannot open it.
	if file != nil {
		_ = file.Close()
		t.Fatal("unprivileged process opened private writer asset")
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatal("private asset permission was not enforced", err)
	}
	fd, err := unix.Open(lockPath, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, syscall.EBADF) {
		t.Fatal("O_PATH descriptor acquired private flock", err)
	}
	fmt.Fprintln(os.Stdout, "PUBLIC_LOCK_HELD_PRIVATE_LOCK_DENIED")
	if _, err = io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

// This test needs an isolated root-capable Linux runner. A non-root component
// run is an explicit contextual skip, never evidence for this native boundary.
func TestPrivateCronWriterResistsActualUnprivilegedDirectoryLocker(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated root-capable Linux runner for actual uid separation")
	}
	root, err := os.MkdirTemp("/tmp", "syswarden-cron-lock-native-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	// Public traversal is intentional: the private file mode must protect flock.
	if err = os.Chmod(root, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	for _, relative := range []string{"etc", DefaultDirectoryPath, "usr", "usr/lib", filepath.Dir(WriterLockRelativePath)} {
		if err = os.MkdirAll(filepath.Join(root, relative), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
		if err = os.Chmod(filepath.Join(root, relative), 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(filepath.Join(root, WriterLockRelativePath), []byte(WriterLockContent), 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(executable) // #nosec G304 -- Read only the current test executable to prepare its guarded unprivileged helper.
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(root, "native-test-helper")
	output, err := os.OpenFile(helper, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755) // #nosec G302 G304 -- Exclusive creation of the copied test helper in its private temporary directory. Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
	if err != nil {
		_ = input.Close()
		t.Fatal(err)
	}
	_, copyErr := io.Copy(output, input)
	if err = errors.Join(copyErr, output.Chmod(0755), output.Close(), input.Close()); err != nil { // #nosec G302 -- [0755] Let the separate unprivileged user execute the copied cron lock helper.
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, helper, "-test.run=^TestPrivateCronUnprivilegedHelper$") // #nosec G204 -- Execute only the copied current test binary with a fixed helper entry and unprivileged credentials, without a shell.
	command.Env = []string{"SYSWARDEN_CRON_LOCK_UNPRIVILEGED_HELPER=" + root}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		_ = stdin.Close()
		if !waited {
			cancel()
			_ = command.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "PUBLIC_LOCK_HELD_PRIVATE_LOCK_DENIED\n" {
		t.Fatal("unprivileged helper did not prove its exact boundary", line, err)
	}
	options := DefaultOptions(func() (string, bool, error) { return "# administrator scheduling remains untouched\n", true, nil })
	options.RootPath = root
	options.AttestCronDProvider = func() error { return nil }
	options.RevalidateLifecycle = func() error { return nil }
	options.RandomMinute = func() (int, error) { return 29, nil }
	if _, err = ReconcileFeed(options); err != nil {
		t.Fatal("unprivileged public flock denied root scheduling", err)
	}
	if state, err := Inspect(options); err != nil || !state.OwnedFeed || state.FeedMinute != 29 {
		t.Fatal("private serialized scheduling was not verified", state, err)
	}
	if err = stdin.Close(); err != nil {
		t.Fatal(err)
	}
	err = command.Wait()
	waited = true
	if err != nil {
		t.Fatal("unprivileged helper did not finish cleanly", err)
	}
}
