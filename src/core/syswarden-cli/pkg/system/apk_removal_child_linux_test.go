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
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const apkRemovalChildMode = "SYSWARDEN_TEST_APK_REMOVAL_CHILD"

func apkRemovalChildCommand(t *testing.T, mode string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(self, "-test.run=^TestAPKRemovalChildHelper$") // #nosec G204 -- This test's executable and fixed helper entry only.
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, apkRemovalChildMode+"=") {
			command.Env = append(command.Env, item)
		}
	}
	command.Env = append(command.Env, apkRemovalChildMode+"="+mode)
	return command
}

func apkRemovalChildOriginalNativeExec(t *testing.T) (string, []string, os.FileInfo) {
	t.Helper()
	if _, err := os.Lstat("/usr/bin/sleep"); err == nil {
		return rpmGuardLifetimeNativeExec(t)
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	// Alpine exposes the native BusyBox sleep entry under /bin. This fixed
	// fallback is permitted only when the other fixed entry is absent.
	file, err := os.Open("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	var magic [4]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "\x7fELF" {
		t.Fatal("fixed Alpine sleep is not a native ELF", err)
	}
	return "/bin/sleep", []string{"sleep", "30"}, info
}

func apkRemovalChildNativeExec(t *testing.T) (string, []string, os.FileInfo) {
	t.Helper()
	path := os.Getenv("SYSWARDEN_TEST_APK_REMOVAL_NATIVE")
	if path == "" || filepath.Base(path) != "native-fixture" {
		t.Fatal("private native executable is not bound")
	}
	_, args, _ := apkRemovalChildOriginalNativeExec(t)
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := root.Lstat("native-fixture")
	if err != nil || !info.Mode().IsRegular() {
		t.Fatal("private native executable is unavailable", err)
	}
	return path, args, info
}

func apkRemovalChildEvidenceTest(t *testing.T, file *os.File) nativeActivationRuntimeFile {
	t.Helper()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, info.Size()))
	if err != nil {
		t.Fatal(err)
	}
	return nativeActivationRuntimeFile{apkTransitionStat(info.Sys().(*syscall.Stat_t)), apkTransitionDigest(raw)}
}

func TestAPKRemovalChildHelper(t *testing.T) {
	mode := os.Getenv(apkRemovalChildMode)
	if mode == "" {
		return
	}
	if strings.HasPrefix(mode, "harness:") {
		apkRemovalChildDeathHarness(t, strings.TrimPrefix(mode, "harness:"))
		return
	}
	if strings.HasPrefix(mode, "parent:") {
		child := apkRemovalChildCommand(t, strings.TrimPrefix(mode, "parent:"))
		child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
		release, err := startNativeRPMGuardChild(child)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		defer func() { _ = stopAPKNativeChild(child.Process.Pid); _ = child.Wait() }()
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		return
	}
	if mode == "after-descriptors" {
		// FD numbers may be reused by the Go runtime. Compare the actual retained
		// inode and bytes instead of treating every occupied number as a leak.
		for _, role := range []int{100, 104, 105, 1000} {
			f := os.NewFile(uintptr(role), "test-inherited")
			if f == nil {
				continue
			}
			info, err := f.Stat()
			if err == nil && info.Mode().IsRegular() {
				raw := make([]byte, 32)
				n, _ := f.ReadAt(raw, 0)
				if bytes.Contains(raw[:n], []byte("private-apk-child-secret")) {
					t.Fatal("private descriptor survived exec", role)
				}
			}
		}
		os.Exit(0)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	parent, err := observeAPKNativeProcess(t.Context(), os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(mode, "hook-") {
		apkRemovalHookLifetimeHelper(t, mode, parent)
		return
	}
	path, args, _ := apkRemovalChildNativeExec(t)
	if mode == "descriptors" {
		path, err = os.Executable()
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	expected := apkRemovalChildEvidenceTest(t, file)
	if mode == "refusals" {
		cases := map[string]func(*apkNativeProcess){
			"wrong-pid":      func(p *apkNativeProcess) { p.PID++ },
			"wrong-start":    func(p *apkNativeProcess) { p.Start++ },
			"wrong-ancestor": func(p *apkNativeProcess) { p.ParentPID++ },
			"wrong-inode":    func(p *apkNativeProcess) { p.Executable.Identity.Inode++ },
			"wrong-digest":   func(p *apkNativeProcess) { p.Executable.SHA256 = strings.Repeat("0", 64) },
		}
		for name, alter := range cases {
			t.Run(name, func(t *testing.T) {
				changed := parent
				alter(&changed)
				if err := prepareAPKRemovalChildExec(t.Context(), changed, file, expected); err == nil {
					t.Fatal("altered passive parent accepted")
				}
			})
		}
		if err := prepareAPKRemovalChildExec(nil, parent, file, expected); err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
			t.Fatal("nil context accepted")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := prepareAPKRemovalChildExec(ctx, parent, file, expected); err == nil {
			t.Fatal("canceled context accepted")
		}
		if err := prepareAPKRemovalChildExec(t.Context(), parent, nil, expected); err == nil {
			t.Fatal("missing native descriptor accepted")
		}
		if err := execAPKRemovalChild(t.Context(), parent, file, expected, "foreign-package"); err == nil {
			t.Fatal("foreign native identity accepted")
		}
		return
	}
	if mode == "descriptors" {
		fd, err := unix.MemfdCreate("private-test-apk-child", unix.MFD_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		secret := os.NewFile(uintptr(fd), "test-secret")
		if secret == nil {
			t.Fatal("missing fixture")
		}
		defer secret.Close()
		if _, err := secret.WriteString("private-apk-child-secret"); err != nil {
			t.Fatal(err)
		}
		for _, role := range []int{100, 104, 105, 1000} {
			assigned, err := unix.FcntlInt(secret.Fd(), unix.F_DUPFD, role)
			if err != nil {
				t.Fatal(err)
			}
			if assigned != role {
				t.Fatal(errors.Join(errors.New("occupied fixture role"), unix.Close(assigned)))
			}
			defer unix.Close(assigned)
		}
		if err := prepareAPKRemovalChildExec(t.Context(), parent, file, expected); err != nil {
			t.Fatal(err)
		}
		for _, role := range []int{100, 104, 105, 1000} {
			flags, err := unix.FcntlInt(uintptr(role), unix.F_GETFD, 0)
			if err != nil || flags&unix.FD_CLOEXEC == 0 {
				t.Fatal("descriptor not close-on-exec", role, err)
			}
		}
		env := []string{apkRemovalChildMode + "=after-descriptors", "LC_ALL=C"}
		err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), []string{"private-apk-child-test", "-test.run=^TestAPKRemovalChildHelper$"}, env)
		runtime.KeepAlive(file)
		t.Fatal(err)
	}
	if err := prepareAPKRemovalChildExec(t.Context(), parent, file, expected); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(os.Stdout, "READY", os.Getpid())
	if mode == "exec" {
		err = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), args, []string{"LC_ALL=C", "LANG=C"})
		runtime.KeepAlive(file)
		t.Fatal(err)
	}
	if mode != "waiting" {
		t.Fatal("unknown private mode")
	}
	for {
		time.Sleep(time.Second)
	}
}

// Subreaper state is confined to this disposable helper process. It owns both
// the killed passive parent and the adopted native child until their wait statuses exist.
func apkRemovalChildDeathHarness(t *testing.T, phase string) {
	t.Helper()
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	parent := apkRemovalChildCommand(t, "parent:"+phase)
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
			t.Fatal("missing exact native child readiness", text)
		}
		child, err = strconv.Atoi(fields[1])
		if err != nil || child <= 1 {
			t.Fatal("invalid native child PID", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("native child readiness deadline exceeded")
	}
	if phase == "exec" {
		_, _, expected := apkRemovalChildNativeExec(t)
		deadline := time.Now().Add(5 * time.Second)
		for {
			current, err := os.Stat(fmt.Sprintf("/proc/%d/exe", child))
			if err == nil && os.SameFile(expected, current) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("native child did not reach the native executable", err)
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
		t.Fatal("passive parent was not killed as requested", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(child, &status, unix.WNOHANG, nil)
		if err != nil {
			t.Fatal("native child was not retained as an owned child", err)
		}
		if pid == child {
			if !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatal("native child did not terminate from parent death", status)
			}
			break
		}
		if time.Now().After(deadline) {
			// Wait4 proved this is our unreaped child, so its PID cannot be reused.
			_ = unix.Kill(child, unix.SIGKILL)
			_, _ = unix.Wait4(child, &status, 0, nil)
			t.Fatal("parent death did not terminate the native child")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var remaining unix.WaitStatus
	if _, err := unix.Wait4(-1, &remaining, unix.WNOHANG, nil); !errors.Is(err, unix.ECHILD) {
		t.Fatal("lifetime harness retained another child", err)
	}
}

func TestAPKRemovalChildParentDeathAndExec(t *testing.T) {
	// Copy only the independently resolved test sleep ELF to an owned fixture.
	// Product execution still requires exact current-owner metadata; running
	// unprivileged tests never broadens that admission to arbitrary owners.
	path, _, _ := apkRemovalChildOriginalNativeExec(t)
	native, err := os.Open(path) // #nosec G304 -- The fixed native sleep ELF is selected by the reviewed test helper.
	if err != nil {
		t.Fatal(err)
	}
	defer native.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	copy, err := root.OpenFile("native-fixture", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700) // #nosec G302 -- [0700] Allow owner execution of the copied native fixture for child process lifecycle checks.
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(copy, io.LimitReader(native, maximumAPKExecutionHelperBytes+1))
	if err := errors.Join(copyErr, copy.Close()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYSWARDEN_TEST_APK_REMOVAL_NATIVE", filepath.Join(root.Name(), "native-fixture"))
	for _, mode := range []string{"harness:waiting", "harness:exec", "descriptors", "refusals"} {
		t.Run(mode, func(t *testing.T) {
			command := apkRemovalChildCommand(t, mode)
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

func TestAPKRemovalChildExecutableRefusesUnboundImages(t *testing.T) {
	for _, kind := range []string{"positive", "digest", "metadata", "writable-descriptor", "writable-mode", "nonexecutable", "setuid", "setgid", "script", "wrong-architecture", "truncated", "unlinked", "hardlinked", "capability"} {
		t.Run(kind, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			file, err := root.OpenFile("native", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0700) // #nosec G302 -- [0700] Provide executable image metadata so the test reaches image binding checks.
			if err != nil {
				t.Fatal(err)
			}
			raw := make([]byte, 64)
			copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
			raw[16] = 2
			raw[18] = 62
			if kind == "script" {
				copy(raw, []byte("#!/bin/sh\nexit 0\n"))
			}
			if kind == "wrong-architecture" {
				raw[18] = 183
			}
			if kind == "truncated" {
				raw = raw[:32]
			}
			if _, err := file.Write(raw); err != nil {
				t.Fatal(err)
			}
			mode := os.FileMode(0700)
			switch kind {
			case "writable-mode":
				mode = 0720
			case "nonexecutable":
				mode = 0600
			case "setuid":
				mode |= os.ModeSetuid
			case "setgid":
				mode |= os.ModeSetgid
			}
			if err := file.Chmod(mode); err != nil {
				t.Fatal(err)
			} // #nosec G302 -- Private inert fixture requires exact adversarial mode bits to test refusal.
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			flags := os.O_RDONLY
			if kind == "writable-descriptor" {
				flags = os.O_RDWR
			}
			file, err = root.OpenFile("native", flags, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if kind == "unlinked" {
				if err := root.Remove("native"); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "hardlinked" {
				if err := root.Link("native", "alias"); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "capability" {
				// VFS_CAP_REVISION_2 plus effective CAP_CHOWN, only on this inert file.
				capability := make([]byte, 20)
				capability[0] = 1
				capability[3] = 2
				capability[4] = 1
				err := unix.Fsetxattr(int(file.Fd()), "security.capability", capability, 0)
				if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EOPNOTSUPP) {
					t.Skip("file capability fixture requires a supporting isolated namespace")
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			expected := apkRemovalChildEvidenceTest(t, file)
			if kind == "digest" {
				expected.SHA256 = strings.Repeat("0", 64)
			}
			if kind == "metadata" {
				expected.Identity.Inode++
			}
			err = attestAPKRemovalChildExecutable(file, expected)
			if kind == "positive" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("unsafe or changed executable accepted", kind)
			}
		})
	}
	if err := attestAPKRemovalChildExecutable(nil, nativeActivationRuntimeFile{}); err == nil {
		t.Fatal("absent binding accepted")
	}
}

func TestAPKRemovalChildExecutableStreamsCompleteImage(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	writer, err := root.OpenFile("native", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0700) // #nosec G302 -- [0700] Set owner execution so the image stream passes the executable mode check.
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	raw := make([]byte, 96*1024+1)
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	raw[16], raw[18], raw[len(raw)-1] = 3, 62, 1
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	file, err := root.Open("native")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.Seek(37, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	expected := apkRemovalChildEvidenceTest(t, file)
	if err := attestAPKRemovalChildExecutable(file, expected); err != nil {
		t.Fatal(err)
	}
	if position, err := file.Seek(0, io.SeekCurrent); err != nil || position != 37 {
		t.Fatal("verification moved the original descriptor offset", position, err)
	}
	if _, err := writer.WriteAt([]byte{2}, int64(len(raw)-1)); err != nil {
		t.Fatal(err)
	}
	changed := apkRemovalChildEvidenceTest(t, file)
	changed.SHA256 = expected.SHA256
	if err := attestAPKRemovalChildExecutable(file, changed); err == nil {
		t.Fatal("stale digest accepted after the final byte changed")
	}
	if err := writer.Truncate(maximumAPKExecutionHelperBytes + 1); err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	changed.Identity = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	if err := attestAPKRemovalChildExecutable(file, changed); err == nil || !strings.Contains(err.Error(), "metadata differs") {
		t.Fatal("oversized executable did not fail the size check", err)
	}
}
