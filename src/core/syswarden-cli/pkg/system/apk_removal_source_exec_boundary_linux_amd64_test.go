//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"fmt"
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

func TestAPKRemovalSourceExecBoundaryChild(t *testing.T) {
	phase := os.Getenv("SYSWARDEN_SOURCE_EXEC_BOUNDARY_TEST")
	if phase == "" {
		return
	}
	if phase == "after" {
		want, err := strconv.ParseUint(os.Getenv("SYSWARDEN_SOURCE_EXEC_EXTRA_INODE"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			fd, err := strconv.Atoi(entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err == nil && st.Ino == want {
				t.Fatal("unknown inherited source reference survived descriptor exec", fd)
			}
		}
		for fd := apkRemovalSourceExecFirstFD; fd < apkRemovalSourceExecFirstFD+9; fd++ {
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
				t.Fatal("original role descriptor did not survive", fd, err)
			}
			if err := unix.Close(fd); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintln(os.Stdout, "source-exec-contained")
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	source, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	image, err := historicalNativeFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if phase == "failure" {
		// The exec target is intentionally nonexecutable. The original child
		// must exit125 after isolation, without returning to the test runtime.
		if err := source.Close(); err != nil {
			t.Fatal(err)
		}
		source = os.NewFile(3, "inert-nonexecutable-target")
	}
	files := make([]*os.File, 9)
	for i := range files {
		files[i] = source
	}
	reserved, err := reserveAPKRemovalSourceExecFDs(files)
	if err != nil {
		t.Fatal(err)
	}
	var extra unix.Stat_t
	if err := unix.Fstat(3, &extra); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(3, unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	// Duplicate an unknown caller reference far beyond the reserved roles.
	fd, err := unix.FcntlInt(3, unix.F_DUPFD, 100)
	if err != nil {
		t.Fatal(err)
	}
	_ = fd // The irreversible boundary must contain this actual descriptor.
	env := []string{"SYSWARDEN_SOURCE_EXEC_BOUNDARY_TEST=after", "SYSWARDEN_SOURCE_EXEC_EXTRA_INODE=" + strconv.FormatUint(extra.Ino, 10)}
	err = execAPKRemovalSourceReserved(reserved, []apkTransitionIdentity{image.Identity}, []string{os.Args[0], "-test.run=^TestAPKRemovalSourceExecBoundaryChild$"}, env)
	t.Fatal("irreversible exec returned instead of exec or exit125", err)
}

func TestAPKRemovalSourceExecContainsUnknownInheritedDescriptorsAndFailure(t *testing.T) {
	for _, phase := range []string{"before", "failure"} {
		t.Run(phase, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "unrelated-reference")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if _, err := file.WriteString("unchanged original caller data"); err != nil {
				t.Fatal(err)
			}
			before, _ := file.Stat()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestAPKRemovalSourceExecBoundaryChild$")
			command.Env = []string{"SYSWARDEN_SOURCE_EXEC_BOUNDARY_TEST=" + phase}
			command.ExtraFiles = []*os.File{file}
			command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			output, err := command.CombinedOutput()
			if phase == "before" {
				if err != nil || !strings.Contains(string(output), "source-exec-contained") {
					t.Fatalf("descriptor containment failed: %v %s", err, output)
				}
			} else {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 125 {
					t.Fatalf("isolated exec failure did not exit125: %v %s", err, output)
				}
			}
			after, statErr := file.Stat()
			data, readErr := os.ReadFile(filepath.Clean(file.Name()))
			if statErr != nil || readErr != nil || !os.SameFile(before, after) || string(data) != "unchanged original caller data" {
				t.Fatal("child isolation changed original caller data or custody", statErr, readErr)
			}
		})
	}
}
