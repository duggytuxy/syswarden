//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Only the child crosses the one-way filter boundary. The production policy
// permits duplication of an existing descriptor and forbids replacement.
func TestNativeRPMQueryDupConfinementChild(t *testing.T) {
	child := os.Getenv("SYSWARDEN_TEST_RPM_DUP_CHILD")
	if child == "" {
		return
	}
	if child != "1" {
		t.Fatal("unknown descriptor confinement child invocation")
	}
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := restrictNativeRPMQuerySyscalls(); err != nil {
		t.Fatal(err)
	}
	duplicated, _, errno := unix.RawSyscall(unix.SYS_DUP, 3, 0, 0)
	if errno != 0 || duplicated == 3 || duplicated == 4 {
		t.Fatal("exact SYS_DUP allowance failed", errno)
	}
	fd := int(duplicated)
	var original, copy unix.Stat_t
	if err := unix.Fstat(3, &original); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(fd, &copy); err != nil || original.Dev != copy.Dev || original.Ino != copy.Ino || original.Mode != copy.Mode {
		t.Fatal("duplicate lost its exact original file identity", err)
	}
	flags, err := unix.FcntlInt(duplicated, unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Fatal("duplicate gained write access", err)
	}
	if _, err := unix.Write(fd, []byte("must refuse")); !errors.Is(err, unix.EBADF) {
		t.Fatal("read-only duplicate became writable", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatal(err)
	}
	for _, number := range []uintptr{unix.SYS_DUP2, unix.SYS_DUP3} {
		if _, _, errno := unix.RawSyscall(number, 3, 4, unix.O_CLOEXEC); errno != unix.EPERM {
			t.Fatal("unrequested descriptor replacement syscall was allowed", number, errno)
		}
	}
	wire := make([]byte, 64)
	n, err := unix.Pread(4, wire, 0)
	if err != nil || string(wire[:n]) != "unrelated target descriptor\n" {
		t.Fatal("denied replacement changed the unrelated descriptor", err)
	}
	_, _ = os.Stdout.WriteString("EXACT_RPM_DUP_CONFINEMENT_PASS\n")
	// Never return a thread across its one-way filter boundary.
	os.Exit(0)
}

func TestNativeRPMQueryDupConfinement(t *testing.T) {
	directory := t.TempDir()
	contents := [][]byte{[]byte("exact retained source descriptor\n"), []byte("unrelated target descriptor\n")}
	var files []*os.File
	for index, name := range []string{"source", "unrelated"} {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, contents[index], 0600); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := file.Close(); err != nil {
				t.Error("close private fixture:", err)
			}
		})
		files = append(files, file)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	command := exec.Command("/proc/self/exe", "-test.run=^TestNativeRPMQueryDupConfinementChild$")
	command.Env = []string{"GOMAXPROCS=2", "SYSWARDEN_TEST_RPM_DUP_CHILD=1"}
	command.ExtraFiles = files
	output, err := runNativeRPMQueryHelper(ctx, command)
	if err != nil || string(output) != "EXACT_RPM_DUP_CONFINEMENT_PASS\n" {
		t.Fatal("actual descriptor syscall confinement failed", err)
	}
	for index, file := range files {
		current, err := os.ReadFile(file.Name())
		if err != nil || !bytes.Equal(current, contents[index]) {
			t.Fatal("descriptor regression changed retained file content", err)
		}
	}
}
