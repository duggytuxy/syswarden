//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalSourceBackupSharedParentPreservesExistingAndCreatesOnlyAbsent(t *testing.T) {
	for _, kind := range []string{"absent", "existing", "file", "symlink", "writable", "canceled", "read-only-missing"} {
		t.Run(kind, func(t *testing.T) {
			path := t.TempDir()
			parent, err := openExistingPinnedServiceDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			defer parent.close()
			name := filepath.Join(path, "backups")
			ctx := t.Context()
			create := true
			switch kind {
			case "existing", "writable":
				if err := mkdirSystemTestAt(path, "backups", 0755); err != nil {
					t.Fatal(err)
				}
				if kind == "writable" {
					if err := chmodSystemTestPathAt(path, "backups", 0777); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(filepath.Join(name, "administrator-backup"), []byte("preserve exactly"), 0600); err != nil {
					t.Fatal(err)
				}
			case "file":
				if err := os.WriteFile(name, []byte("administrator content"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(path, name); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "read-only-missing":
				create = false
			}
			before, beforeErr := os.Lstat(name)
			backup, _, created, err := openAPKRemovalSourceBackupChild(ctx, parent, create)
			if backup != nil {
				backup.close()
			}
			wantSuccess := kind == "absent" || kind == "existing"
			if (err == nil) != wantSuccess || created != (kind == "absent") {
				t.Fatal("shared parent creation/refusal differs", created, err)
			}
			after, afterErr := os.Lstat(name)
			if beforeErr == nil {
				if afterErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatal("existing administrator parent was replaced or repaired", afterErr)
				}
			} else if kind != "absent" && !errors.Is(afterErr, os.ErrNotExist) {
				t.Fatal("refusal created shared ancestry", afterErr)
			}
			if kind == "existing" {
				data, err := readSystemTestFileAt(name, "administrator-backup")
				if err != nil || string(data) != "preserve exactly" {
					t.Fatal("unrelated backup changed", err)
				}
			}
		})
	}
}

func TestAPKRemovalSourceBackupExclusiveParentCreationRefusesRace(t *testing.T) {
	path := t.TempDir()
	parent, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.close()
	if _, err := parent.root.Lstat("backups"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture parent not absent", err)
	}
	// A different creator wins after the original absence observation.
	if err := os.Mkdir(filepath.Join(path, "backups"), 0700); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(filepath.Join(path, "backups"))
	if err := createAPKRemovalSharedBackupParent(t.Context(), parent); !errors.Is(err, unix.EEXIST) {
		t.Fatal("competing shared parent was adopted", err)
	}
	after, _ := os.Stat(filepath.Join(path, "backups"))
	if !os.SameFile(before, after) || after.Mode().Perm() != 0700 {
		t.Fatal("competing shared parent was repaired or replaced")
	}
}
