//go:build linux

package runtimecontrol

import (
	"context"
	"crypto/sha256"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func executableFixture(t *testing.T) (string, string) {
	t.Helper()
	base := t.TempDir()
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := root.MkdirAll("opt/syswarden/bin", 0755); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("opt/syswarden/bin/core", []byte("inert executable bytes\n"), 0750); err != nil {
		t.Fatal(err)
	}
	return base, "opt/syswarden/bin/core"
}

func TestExecutableReviewPinsImageAndAncestorsUntilClosed(t *testing.T) {
	for _, change := range []string{"none", "bytes", "inode", "permissions", "parent", "symlink", "cancel", "closed"} {
		t.Run(change, func(t *testing.T) {
			base, relative := executableFixture(t)
			image, err := captureExecutableAt(t.Context(), base, relative, os.Geteuid())
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := image.Close(); err != nil {
					t.Error(err)
				}
			}()
			if image.SHA256() != fmt.Sprintf("%x", sha256.Sum256([]byte("inert executable bytes\n"))) {
				t.Fatal("wrong captured bytes")
			}
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			}()
			ctx := t.Context()
			switch change {
			case "bytes":
				err = root.WriteFile(relative, []byte("different inert image\n"), 0750)
			case "inode":
				err = root.Rename(relative, relative+".retained")
				if err == nil {
					err = root.WriteFile(relative, []byte("inert executable bytes\n"), 0750)
				}
			case "permissions":
				err = root.Chmod(relative, 0770)
			case "parent":
				err = root.Rename("opt/syswarden/bin", "opt/syswarden/retained-bin")
				if err == nil {
					err = root.Mkdir("opt/syswarden/bin", 0755)
				}
			case "symlink":
				err = root.Rename(relative, relative+".retained")
				if err == nil {
					err = root.Symlink("core.retained", relative)
				}
			case "cancel":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			case "closed":
				err = image.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := image.Revalidate(ctx); (err == nil) != (change == "none") {
				t.Fatal("unexpected custody result", err)
			}
		})
	}
}

func TestExecutableCaptureRefusesUnsafeInputBeforeFollowingIt(t *testing.T) {
	for _, change := range []string{"parent-write", "file-write", "symlink", "hardlink", "fifo"} {
		t.Run(change, func(t *testing.T) {
			base, relative := executableFixture(t)
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			}()
			switch change {
			case "parent-write":
				err = root.Chmod("opt/syswarden", 0777)
			case "file-write":
				err = root.Chmod(relative, 0777)
			case "hardlink":
				err = root.Link(relative, relative+".alias")
			case "symlink":
				err = root.Rename(relative, relative+".retained")
				if err == nil {
					err = root.Symlink("core.retained", relative)
				}
			case "fifo":
				err = root.Remove(relative)
				if err == nil {
					err = unix.Mkfifo(filepath.Join(base, relative), 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if image, err := captureExecutableAt(t.Context(), base, relative, os.Geteuid()); err == nil {
				if closeErr := image.Close(); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal("unsafe executable accepted")
			}
		})
	}
}
