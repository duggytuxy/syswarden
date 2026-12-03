//go:build linux

package system

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeUpdateSharedDEBParentsMatchPackageHooks(t *testing.T) {
	const policy = "../../../../../scripts/ci/package_deb_shared_parent_custody.sh"
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-eu", "-c", ". \"$1\"\nsyswarden_deb_shared_parents", "test", policy)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	got, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("read package hook directory policy: %v: %s", err, got)
	}
	want := "/" + strings.Join(nativeDEBSharedParents, "\n/") + "\n"
	if string(got) != want {
		t.Fatalf("package hook directories %q differ from the update policy %q", got, want)
	}
}

func TestNativeUpdateDetectsSharedDEBDirectoryMovementBetweenChecks(t *testing.T) {
	for _, change := range []string{"usr/local/bin", "usr/local", "previously-watched-child"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			const directory = "usr/local/bin"
			bin := filepath.Join(root, directory)
			if err := mkdirAllSystemTestAt(root, directory, 0755); err != nil {
				t.Fatal(err)
			}
			plan := nativeUpdatePairFixture()
			leaf := nativeUpdateMember{Path: directory + "/syswarden", Kind: "symlink", Mode: 0777, Target: "/opt/syswarden/bin/syswarden-cli"}
			shared := nativeUpdateMember{Path: directory, Kind: "directory", Mode: 0755, SHA256: apkTransitionDigest(nil)}
			plan.Source.Archive.Members = append(plan.Source.Archive.Members, leaf, shared)
			plan.Candidate.Archive.Members = append(plan.Candidate.Archive.Members, leaf)
			fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			if err != nil {
				t.Fatal(err)
			}
			m := &nativeUpdateMonitor{fd: fd}
			defer m.Close()
			wd, err := unix.InotifyAddWatch(fd, bin, unix.IN_ONLYDIR|unix.IN_CREATE)
			if err != nil {
				t.Fatal(err)
			}
			m.filters = map[int]map[string]bool{wd: {"protected-child": true}}
			if err := m.holdDEBSharedParents(plan, root); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bin, "ordinary-child"), []byte("child"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := m.Revalidate(t.Context()); err != nil {
				t.Fatalf("ordinary child write lost directory custody: %v", err)
			}
			if change == "previously-watched-child" {
				if err := os.WriteFile(filepath.Join(bin, "protected-child"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				name := filepath.Join(root, change)
				if err := os.Rename(name, name+".moved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(name+".moved", name); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.Revalidate(t.Context()); err == nil {
				t.Fatalf("accepted protected change %s between checks", change)
			}
		})
	}
}
