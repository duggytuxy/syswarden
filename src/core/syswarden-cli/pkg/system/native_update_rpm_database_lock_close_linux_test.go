//go:build linux

package system

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// Closing a writable descriptor without changing its file still emits
// IN_CLOSE_WRITE. It is not evidence that bytes or metadata changed.
func TestNativeRPMDatabaseKernelLockClose(t *testing.T) {
	for _, mutation := range []string{"close-only", "write", "truncate-restore", "permissions", "replace", "remove"} {
		t.Run(mutation, func(t *testing.T) {
			directory := t.TempDir()
			root, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			name := ".rpm.lock"
			if err := root.WriteFile(name, nil, 0600); err != nil {
				t.Fatal(err)
			}
			before, err := root.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			watch, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(watch)
			mask := uint32(unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_ONLYDIR)
			wd, err := unix.InotifyAddWatch(watch, directory, mask)
			if err != nil {
				t.Fatal(err)
			}
			file, err := root.OpenFile(name, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			switch mutation {
			case "write":
				_, err = file.Write([]byte("changed"))
			case "truncate-restore":
				err = file.Truncate(1)
				if err == nil {
					err = file.Truncate(0)
				}
			case "permissions":
				err = file.Chmod(0400)
			case "replace":
				err = root.Rename(name, "old-lock")
				if err == nil {
					err = root.WriteFile(name, nil, 0600)
				}
			case "remove":
				err = root.Remove(name)
			}
			closeErr := file.Close()
			if err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
			var raw [4096]byte
			n, err := unix.Read(watch, raw[:])
			if err != nil || n <= 0 {
				t.Fatal("kernel produced no complete close event", n, err)
			}
			set := nativeRPMDatabaseWriteSet{watchDescriptor: wd}
			got := set.events(raw[:n])
			if mutation == "close-only" {
				after, err := root.Lstat(name)
				if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
					t.Fatal("no-op close changed the held lock", err)
				}
				if got != nil {
					t.Fatal("unchanged native lock close refused", got)
				}
			} else if got == nil {
				t.Fatal("actual lock mutation was admitted", mutation)
			}
		})
	}
}
