//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPKTransitionRootRequiresProtectedExistingParent(t *testing.T) {
	for _, kind := range []string{"missing", "symlink", "writable", "foreign-owner", "safe"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			parent := filepath.Join(base, "backups")
			target := filepath.Join(parent, filepath.Base(apkTransitionRoot))
			if kind != "missing" {
				if err := os.Mkdir(parent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
			switch kind {
			case "symlink":
				if err := os.Rename(parent, parent+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(parent+".saved", parent); err != nil {
					t.Fatal(err)
				}
			case "writable":
				if err := os.Chmod(parent, 0777); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "foreign-owner":
				if os.Geteuid() != 0 {
					t.Skip("foreign ownership requires the isolated root user namespace pass")
				}
				if err := os.Chown(parent, 1, 1); err != nil {
					t.Fatal(err)
				}
			}
			var before os.FileInfo
			if kind != "missing" {
				var err error
				before, err = os.Lstat(parent)
				if err != nil {
					t.Fatal(err)
				}
			}
			directory, err := openAPKTransitionRoot(target, true)
			if kind == "safe" {
				if err != nil {
					t.Fatal(err)
				}
				info, err := directory.file.Stat()
				if err != nil || info.Mode() != os.ModeDir|0700 {
					t.Fatal("private journal metadata is incorrect", err)
				}
				if err := closeAPKExecutionDirectory(directory); err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil {
					_ = closeAPKExecutionDirectory(directory)
					t.Fatal("unsafe or absent backup parent accepted")
				}
				if kind == "missing" && !strings.Contains(err.Error(), "existing protected backup parent") {
					t.Fatal("missing parent diagnostic is not actionable", err)
				}
				if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refusal created private custody", err)
				}
			}
			after, statErr := os.Lstat(parent)
			if kind == "missing" {
				if !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("missing parent was created", statErr)
				}
				return
			}
			if statErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatal("existing parent changed", statErr)
			}
			beforeIdentity, beforeErr := apkLauncherIdentity(before)
			afterIdentity, afterErr := apkLauncherIdentity(after)
			if beforeErr != nil || afterErr != nil || !apkLauncherSameParent(beforeIdentity, afterIdentity) {
				t.Fatal("existing parent ownership or authority changed", beforeErr, afterErr)
			}
		})
	}
}
