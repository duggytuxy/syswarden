//go:build linux

package firewall

import (
	"os"
	"path/filepath"
	"testing"
)

// All mode changes stay below an outer private test directory.
func privateEnforcementFixture(t *testing.T) *enforcementFixture {
	t.Helper()
	f := newEnforcementFixture(t)
	parent := filepath.Join(t.TempDir(), "runtime")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(parent, "runtime.lock")
	if err := os.Rename(f.lock, lock); err != nil {
		t.Fatal(err)
	}
	f.lock = lock
	return f
}

func TestEnforcementLockParentReadOnly(t *testing.T) {
	f := privateEnforcementFixture(t)
	parent := filepath.Dir(f.lock)
	snapshot := func(path string) os.FileInfo {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	dirBefore, fileBefore := snapshot(parent), snapshot(f.lock)
	f.check(t.Context(), 7, "matched", "matched")
	if !sameNFTPersistenceIdentity(dirBefore, snapshot(parent)) || !sameNFTPersistenceIdentity(fileBefore, snapshot(f.lock)) {
		t.Fatal("observation changed the lock or its parent")
	}

	// Other services can create their own runtime directories during a read.
	f.onRead = func() {
		if err := os.Mkdir(filepath.Join(parent, "unrelated"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	f.check(t.Context(), 7, "matched", "matched")
	if data, err := os.ReadFile(f.lock); err != nil || string(data) != "unchanged" {
		t.Fatal("observation changed lock contents", err)
	}
}

func TestEnforcementLockParentModeChange(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"safe mode changed", 0755},
		{"group writable", 0775},
		{"other writable", 0757},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := privateEnforcementFixture(t)
			parent := filepath.Dir(f.lock)
			f.onRead = func() {
				if err := os.Chmod(parent, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			f.check(t.Context(), 0, "unknown", "unknown")
			if info, err := os.Lstat(parent); err != nil || info.Mode().Perm() != tc.mode {
				t.Fatal("observation repaired the changed parent mode", err)
			}
			if tc.mode == 0755 {
				f.check(t.Context(), 7, "matched", "matched")
				return
			}
			f.check(t.Context(), 0, "unknown", "unknown")
			if len(f.commands) != 0 {
				t.Fatal("read under an unsafe parent")
			}
		})
	}
}

func TestEnforcementLockParentReplacement(t *testing.T) {
	for _, name := range []string{"new directory", "symlink to original"} {
		t.Run(name, func(t *testing.T) {
			f := privateEnforcementFixture(t)
			parent := filepath.Dir(f.lock)
			moved := filepath.Join(t.TempDir(), "original")
			before, err := os.Lstat(f.lock)
			if err != nil {
				t.Fatal(err)
			}
			f.onRead = func() {
				if err := os.Rename(parent, moved); err != nil {
					t.Fatal(err)
				}
				if name == "symlink to original" {
					if err := os.Symlink(moved, parent); err != nil {
						t.Fatal(err)
					}
					return
				}
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(moved, filepath.Base(f.lock)), f.lock); err != nil {
					t.Fatal(err)
				}
			}
			f.check(t.Context(), 0, "unknown", "unknown")
			after, err := os.Lstat(f.lock)
			if err != nil || !sameNFTFileIdentity(before, after) {
				t.Fatal("fixture did not retain the same lock inode and metadata", err)
			}
			if name == "symlink to original" {
				f.check(t.Context(), 0, "unknown", "unknown")
				if len(f.commands) != 0 {
					t.Fatal("read through a symlinked parent")
				}
			}
		})
	}
}
