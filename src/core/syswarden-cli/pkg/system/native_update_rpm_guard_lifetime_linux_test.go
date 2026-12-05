//go:build linux

package system

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const rpmGuardLifetimeMode = "SYSWARDEN_TEST_RPM_GUARD_LIFETIME"

func rpmGuardLifetimeEnvironment(mode string) []string {
	result := []string{}
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, rpmGuardLifetimeMode+"=") {
			result = append(result, item)
		}
	}
	return append(result, rpmGuardLifetimeMode+"="+mode)
}

func rpmGuardLifetimeCommand(t *testing.T, mode string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(self, "-test.run=^TestNativeRPMGuardLifetimeHelper$") // #nosec G204 -- Only this test's retained executable and fixed helper entry run.
	command.Env = rpmGuardLifetimeEnvironment(mode)
	return command
}

// Some distributions package sleep as one exact GNU coreutils shebang. Select
// its native ELF explicitly so the exec observation compares the image actually
// running. Unknown scripts never become executable test inputs.
func rpmGuardLifetimeNativeExec(t *testing.T) (string, []string, os.FileInfo) {
	t.Helper()
	path, arguments := "/usr/bin/sleep", []string{"sleep", "30"}
	for attempt := 0; attempt < 2; attempt++ {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		info, statErr := file.Stat()
		attributeErr := verifyNativeRPMGuardInstaller(file)
		header, readErr := io.ReadAll(io.LimitReader(file, 256))
		if err := errors.Join(statErr, attributeErr, readErr, file.Close()); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(string(header), "\x7fELF") {
			return path, arguments, info
		}
		if attempt != 0 || string(header) != "#!/usr/bin/coreutils --coreutils-prog-shebang=sleep\n" {
			t.Fatal("native lifetime fixture has an unrecognized executable format")
		}
		path, arguments = "/usr/bin/coreutils", []string{"coreutils", "--coreutils-prog=sleep", "30"}
	}
	t.Fatal("native lifetime fixture did not resolve to an ELF image")
	return "", nil, nil
}

func TestNativeRPMGuardLifetimeHelper(t *testing.T) {
	mode := os.Getenv(rpmGuardLifetimeMode)
	if mode == "" {
		return
	}
	if strings.HasPrefix(mode, "parent:") {
		child := rpmGuardLifetimeCommand(t, strings.TrimPrefix(mode, "parent:"))
		child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
		release, err := startNativeRPMGuardChild(child)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		defer func() {
			_ = stopAPKNativeChild(child.Process.Pid)
			_ = child.Wait()
		}()
		_, err = io.Copy(io.Discard, os.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if strings.HasPrefix(mode, "harness:") {
		rpmGuardParentDeathHarness(t, strings.TrimPrefix(mode, "harness:"))
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	parent := os.Getppid()
	if err := bindNativeRPMGuardParent(parent); err != nil {
		t.Fatal(err)
	}
	if err := verifyNativeRPMGuardParent(parent); err != nil {
		t.Fatal(err)
	}
	if mode == "exec" {
		// The harness observes the native executable inode before killing the
		// coordinator. Re-executing Go would introduce another runtime thread
		// transition before a test goroutine could inspect PR_GET_PDEATHSIG.
		path, arguments, _ := rpmGuardLifetimeNativeExec(t)
		fmt.Fprintln(os.Stdout, "READY", os.Getpid())
		if err := unix.Exec(path, arguments, []string{"LC_ALL=C", "LANG=C"}); err != nil { // #nosec G204 -- Fixed native sleep or exact GNU coreutils entry selected above.
			t.Fatal(err)
		}
		return
	}
	if mode == "negative" {
		if err := bindNativeRPMGuardParent(parent + 1); err == nil {
			t.Fatal("unrelated parent admitted")
		}
		if err := unix.Prctl(unix.PR_SET_PDEATHSIG, 0, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err := verifyNativeRPMGuardParent(parent); err == nil {
			t.Fatal("cleared parent-death signal admitted")
		}
		return
	}
	if mode != "waiting" {
		t.Fatal("unknown lifetime helper mode")
	}
	fmt.Fprintln(os.Stdout, "READY", os.Getpid())
	for {
		time.Sleep(time.Second)
	}
}

// Subreaper state is confined to this disposable helper process. It owns both
// the killed coordinator and the adopted guard until their wait statuses exist.
func rpmGuardParentDeathHarness(t *testing.T, phase string) {
	t.Helper()
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	parent := rpmGuardLifetimeCommand(t, "parent:"+phase)
	input, err := parent.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := input.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Error(err)
		}
	}()
	output, err := parent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := output.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Error(err)
		}
	}()
	parent.Stderr = os.Stderr
	release, err := startNativeRPMGuardChild(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	defer rpmGuardReapAdoptedChildren(t)
	waited := false
	defer func() {
		if !waited {
			_ = parent.Process.Kill()
			_ = parent.Wait()
		}
	}()
	line := make(chan string, 1)
	go func() {
		text, _ := bufio.NewReader(io.LimitReader(output, 128)).ReadString('\n')
		line <- text
	}()
	var child int
	select {
	case text := <-line:
		fields := strings.Fields(text)
		if len(fields) != 2 || fields[0] != "READY" {
			t.Fatal("missing exact guard readiness", text)
		}
		child, err = strconv.Atoi(fields[1])
		if err != nil || child <= 1 {
			t.Fatal("invalid guard PID", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("guard readiness deadline exceeded")
	}
	if phase == "exec" {
		_, _, expected := rpmGuardLifetimeNativeExec(t)
		deadline := time.Now().Add(5 * time.Second)
		for {
			current, err := os.Stat(fmt.Sprintf("/proc/%d/exe", child))
			if err == nil && os.SameFile(expected, current) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("guard did not reach the native executable", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// A process-directed death signal must also survive the child's same-PID exec.
	if err := parent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = parent.Wait()
	waited = true
	var exited *exec.ExitError
	if !errors.As(err, &exited) || exited.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("coordinator was not killed as requested", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(child, &status, unix.WNOHANG, nil)
		if err != nil {
			t.Fatal("guard was not retained as an owned child", err)
		}
		if pid == child {
			if !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatal("guard did not terminate from parent death", status)
			}
			break
		}
		if time.Now().After(deadline) {
			// Wait4 proved this is our unreaped child, so its PID cannot be reused.
			_ = unix.Kill(child, unix.SIGKILL)
			_, _ = unix.Wait4(child, &status, 0, nil)
			t.Fatal("parent death did not terminate the guard")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var remaining unix.WaitStatus
	if _, err := unix.Wait4(-1, &remaining, unix.WNOHANG, nil); !errors.Is(err, unix.ECHILD) {
		t.Fatal("lifetime harness retained another child", err)
	}
}

func TestNativeRPMGuardParentDeathAndRegistrationRefusal(t *testing.T) {
	for _, mode := range []string{"harness:waiting", "harness:exec", "negative"} {
		t.Run(mode, func(t *testing.T) {
			command := rpmGuardLifetimeCommand(t, mode)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			bounded := exec.CommandContext(ctx, command.Path, command.Args[1:]...) // #nosec G204 -- Fixed private helper command constructed immediately above.
			bounded.Env = command.Env
			// Explicit file diagnostics avoid exec.Wait copying goroutines when
			// a failed helper retains a descriptor. Every descendant also has
			// kernel parent-death protection from its retained creator thread.
			output, err := os.CreateTemp(t.TempDir(), "lifetime-output-")
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := output.Close(); err != nil {
					t.Error(err)
				}
			}()
			bounded.Stdout, bounded.Stderr = output, output
			release, err := startNativeRPMGuardChild(bounded)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if err := bounded.Wait(); err != nil {
				data, readErr := os.ReadFile(output.Name())
				t.Fatalf("lifetime control failed: %v; diagnostics: %v\n%s", err, readErr, data)
			}
		})
	}
}

func TestNativeRPMGuardCreatorRejectsReuseAndJoinsFailedStart(t *testing.T) {
	if _, err := startNativeRPMGuardChild(nil); err == nil {
		t.Fatal("nil command admitted")
	}
	command := exec.Command(filepath.Join(t.TempDir(), "absent")) // #nosec G204 -- Deliberately absent child path inside this test's private temporary directory.
	if release, err := startNativeRPMGuardChild(command); err == nil || release != nil {
		t.Fatal("failed start retained a creator", err)
	}
	if _, err := startNativeRPMGuardChild(command); err == nil {
		t.Fatal("reused failed command admitted")
	}
}

func TestNativeRPMGuardInstallerRefusesPrivilegeChangingModes(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "inert-installer-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := verifyNativeRPMGuardInstaller(file); err != nil {
		t.Fatal("ordinary inert file refused", err)
	}
	for _, mode := range []os.FileMode{0700 | os.ModeSetuid, 0700 | os.ModeSetgid} {
		if err := file.Chmod(mode); err != nil {
			t.Fatal(err)
		}
		if err := verifyNativeRPMGuardInstaller(file); err == nil {
			t.Fatal("privilege-changing installer mode admitted", mode)
		}
	}
	if err := verifyNativeRPMGuardInstaller(nil); err == nil {
		t.Fatal("missing installer admitted")
	}
}

// This runs only inside the disposable subreaper helper, after its coordinator
// has been reaped. All remaining children originated in this helper. Require
// explicit reap even when readiness or the native-exec observation fails.
func rpmGuardReapAdoptedChildren(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, unix.WNOHANG, nil)
		if errors.Is(err, unix.ECHILD) {
			return
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Error("adopted-child reap failed", err)
			return
		}
		if pid > 0 {
			continue
		}
		paths, err := filepath.Glob("/proc/self/task/*/children")
		if err != nil {
			t.Error(err)
			return
		}
		for _, path := range paths {
			raw, err := os.ReadFile(path) // #nosec G304 -- Paths come only from the fixed /proc/self/task/*/children glob above.
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				t.Error(err)
				continue
			}
			for _, value := range strings.Fields(string(raw)) {
				child, err := strconv.Atoi(value)
				if err != nil || child <= 1 {
					t.Error("invalid adopted child", value)
					continue
				}
				// Successful Wait4 proves this is still our unreaped child.
				observed, err := unix.Wait4(child, &status, unix.WNOHANG, nil)
				if err == nil && observed == 0 {
					if err := unix.Kill(child, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
						t.Error(err)
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Error("adopted-child cleanup deadline exceeded")
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
