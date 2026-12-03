//go:build linux

package system

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNativeUpdateRecoveryWatchRefusesChangedThenRestoredSharedLink(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(map[bool]string{false: "untouched", true: "changed-then-restored"}[changed], func(t *testing.T) {
			directory := t.TempDir()
			link := filepath.Join(directory, "candidate-link")
			if err := os.Symlink("../../../../opt/syswarden/bin/syswarden-core", link); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
			if err != nil {
				t.Fatal(err)
			}
			monitor := &nativeUpdateMonitor{fd: fd, filters: map[int]map[string]bool{}, nativeEvents: map[int]nativeUpdateWatchAllowance{}}
			defer func() {
				if err := monitor.Close(); err != nil {
					t.Error(err)
				}
			}()
			wd, err := unix.InotifyAddWatch(fd, directory, unix.IN_ATTRIB|unix.IN_CLOSE_WRITE|unix.IN_CREATE|unix.IN_DELETE|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_ONLYDIR)
			if err != nil {
				t.Fatal(err)
			}
			monitor.nativeEvents[wd] = nativeUpdateWatchAllowance{}
			if changed {
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("unrelated-target", link); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../../../opt/syswarden/bin/syswarden-core", link); err != nil {
					t.Fatal(err)
				}
			}
			if err := monitor.Revalidate(t.Context()); (err != nil) != changed {
				t.Fatal("wrong strict recovery witness", err)
			}
			if changed && monitor.Revalidate(t.Context()) == nil {
				t.Fatal("draining changed shared-tree evidence restored authority")
			}
		})
	}
}
