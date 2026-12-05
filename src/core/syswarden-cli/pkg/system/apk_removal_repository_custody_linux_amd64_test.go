//go:build linux && amd64

package system

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestAPKRemovalFirstHookDescriptorNamesRequireProcfsProvenance(t *testing.T) {
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Close()
	mount, err := activationCronieRootMount(proc)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := proc.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.Close()
	pid := os.Getpid()
	names, err := readAPKRemovalFirstHookDescriptorNames(anchor, pid, mount)
	if err != nil || len(names) == 0 || len(names) > 5 {
		t.Fatalf("original procfs inventory failed: names=%v err=%v", names, err)
	}

	path := t.TempDir()
	fds := filepath.Join(path, strconv.Itoa(pid), "fd")
	if err := os.MkdirAll(fds, 0700); err != nil {
		t.Fatal(err)
	}
	foreign, err := os.OpenInRoot(path, ".")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if _, err := readAPKRemovalFirstHookDescriptorNames(foreign, pid, mount); err == nil {
		t.Fatal("empty ordinary directory supplied a kernel descriptor inventory")
	}
	for _, name := range []string{"0", "1", "2"} {
		if err := os.WriteFile(filepath.Join(fds, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readAPKRemovalFirstHookDescriptorNames(foreign, pid, mount); err == nil {
		t.Fatal("ordinary directory entries supplied a standard-I/O-only inventory")
	}
	// Exercise the inner directory lookup independently of the root mount.
	foreignMount, err := openRCWireGuardMutexMount(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(fds, fds+"-other"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("fd-other", fds); err != nil {
		t.Fatal(err)
	}
	if _, err := readAPKRemovalFirstHookDescriptorNames(foreign, pid, foreignMount); err == nil {
		t.Fatal("descriptor inventory followed a substituted directory name")
	}
}
