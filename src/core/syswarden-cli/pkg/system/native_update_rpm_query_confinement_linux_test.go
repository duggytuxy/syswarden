//go:build linux

package system

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeRPMQuerySeccompProcess(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_RPM_SECCOMP_CHILD") == "unfiltered" {
		if err := unix.Connect(3, &unix.SockaddrUnix{Name: os.Getenv("SYSWARDEN_TEST_RPM_SOCKET")}); err != nil {
			t.Fatal("unfiltered child could not connect to retained parent socket", err)
		}
		os.Exit(0)
	}
	if os.Getenv("SYSWARDEN_TEST_RPM_SECCOMP_CHILD") == "1" {
		runtime.LockOSThread()
		fd, err := unix.MemfdCreate("rpm-query-reference", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		if err != nil {
			t.Fatal(err)
		}
		reference := os.NewFile(uintptr(fd), "rpm-query-reference")
		if _, err := unix.FcntlInt(reference.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE); err != nil {
			t.Fatal(err)
		}
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err := restrictNativeRPMQuerySyscalls(); err != nil {
			t.Fatal(err)
		}
		if seals, err := unix.FcntlInt(reference.Fd(), unix.F_GET_SEALS, 0); err != nil || seals&unix.F_SEAL_WRITE == 0 {
			t.Fatal("cannot read the immutable archive seals", err)
		}
		calls := []func() error{
			func() error { _, err := unix.FcntlInt(reference.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL); return err },
			func() error {
				fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
				if fd >= 0 {
					if cleanupErr := unix.Close(fd); cleanupErr != nil {
						t.Error("private fixture cleanup:", cleanupErr)
					}
				}
				return err
			},
			func() error { return unix.Connect(3, &unix.SockaddrUnix{Name: os.Getenv("SYSWARDEN_TEST_RPM_SOCKET")}) },
			func() error { return unix.Sendto(3, []byte("must refuse"), 0, nil) },
			func() error { return unix.Sendmsg(3, []byte("must refuse"), nil, nil, 0) },
			func() error { return unix.Kill(os.Getppid(), 0) },
			func() error { _, err := unix.FcntlInt(3, unix.F_SETOWN, os.Getppid()); return err },
			func() error {
				var limit unix.Rlimit
				return unix.Prlimit(os.Getppid(), unix.RLIMIT_NOFILE, nil, &limit)
			},
			func() error { return unix.Unshare(unix.CLONE_NEWNET) },
			func() error { return unix.Mount("", "/", "", unix.MS_REMOUNT, "") },
			func() error { _, err := unix.IoctlGetInt(1, unix.TIOCGETD); return err },
		}
		for i, call := range calls {
			if err := call(); !errors.Is(err, unix.EPERM) {
				t.Fatalf("restricted syscall %d: %v", i, err)
			}
		}
		// No return to the unrestricted Go thread pool after the one-way boundary.
		os.Exit(0)
	}
	// Keep the filesystem endpoint usable even with a long validation TMPDIR.
	// The child names the parent's retained descriptor, not its own fd table.
	directory := filepath.Join(t.TempDir(), strings.Repeat("socket-parent-", 10))
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	heldDirectory, err := os.Open(directory) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	defer heldDirectory.Close()
	name := fmt.Sprintf("/proc/%d/fd/%d/native-service.sock", os.Getpid(), heldDirectory.Fd())
	directName := filepath.Join(directory, "native-service.sock")
	listener, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(listener)
	// This is the original fixture failure, before any seccomp child starts.
	if err = unix.Bind(listener, &unix.SockaddrUnix{Name: directName}); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("overlong filesystem socket control: %v", err)
	}
	if err = unix.Bind(listener, &unix.SockaddrUnix{Name: name}); err != nil {
		t.Fatal(err)
	}
	socketInfo, err := os.Lstat(directName)
	if err != nil || socketInfo.Mode()&os.ModeSocket == 0 {
		t.Fatal("bound filesystem socket is absent", err)
	}
	checkSocket := func() {
		t.Helper()
		for _, path := range []string{directName, name} {
			current, err := os.Lstat(path)
			if err != nil || !os.SameFile(socketInfo, current) || current.Mode() != socketInfo.Mode() {
				t.Fatalf("retained filesystem socket changed at %s: %v", path, err)
			}
		}
	}
	checkSocket()
	if err = unix.Listen(listener, 1); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"unfiltered", "1"} {
		client, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		held := os.NewFile(uintptr(client), "native-test-socket")
		defer held.Close()
		command := exec.Command(os.Args[0], "-test.run=^TestNativeRPMQuerySeccompProcess$") // #nosec G204 G702 -- exact current test executable and fixed test entry
		command.Env = append(os.Environ(), "SYSWARDEN_TEST_RPM_SECCOMP_CHILD="+mode, "SYSWARDEN_TEST_RPM_SOCKET="+name)
		command.ExtraFiles = []*os.File{held}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("actual syscall confinement mode=%s: %v %s", mode, err, output)
		}
		if mode == "unfiltered" {
			accepted, _, err := unix.Accept4(listener, unix.SOCK_CLOEXEC)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(accepted)
		}
		checkSocket()
	}
}

func TestNativeRPMQueryLandlockProcess(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_RPM_LANDLOCK_CHILD") == "1" {
		runtime.LockOSThread()
		scratch := os.Getenv("SYSWARDEN_TEST_RPM_SCRATCH")
		outside := os.Getenv("SYSWARDEN_TEST_RPM_OUTSIDE")
		f, err := os.Open(scratch) // #nosec G304 G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err = restrictNativeRPMQueryWrites(int(f.Fd())); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(scratch, "allowed"), []byte("private query output"), 0600); err != nil { // #nosec G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
			t.Fatal(err)
		}
		if err = os.WriteFile(outside, []byte("must refuse"), 0600); !errors.Is(err, unix.EACCES) { // #nosec G703 -- The guarded child receives parent-created private fixture paths; permitted and denied operations exercise confinement without accessing administrator data.
			t.Fatal("outside write", err)
		}
		if f, err = os.OpenFile("/dev/null", os.O_WRONLY, 0); !errors.Is(err, unix.EACCES) {
			if f != nil {
				if cleanupErr := f.Close(); cleanupErr != nil {
					t.Error("private fixture cleanup:", cleanupErr)
				}
			}
			t.Fatal("device write escaped restriction", err)
		}
		os.Exit(0)
	}
	root := t.TempDir()
	scratch := filepath.Join(root, "scratch")
	if err := os.Mkdir(scratch, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "administrator")
	original := []byte("preserved administrator bytes")
	if err := os.WriteFile(outside, original, 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestNativeRPMQueryLandlockProcess$") // #nosec G204 G702 -- exact current test executable and fixed test entry
	command.Env = append(os.Environ(), "SYSWARDEN_TEST_RPM_LANDLOCK_CHILD=1", "SYSWARDEN_TEST_RPM_SCRATCH="+scratch, "SYSWARDEN_TEST_RPM_OUTSIDE="+outside)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("actual filesystem confinement: %v %s", err, output)
	}
	if current, err := os.ReadFile(outside); err != nil || !bytes.Equal(current, original) { // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		t.Fatal("outside bytes changed", err)
	}
}
