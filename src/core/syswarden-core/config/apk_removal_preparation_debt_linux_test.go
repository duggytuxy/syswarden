//go:build linux

package config

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestAPKPreparationDebtRefusesEveryCreatedNamespace(t *testing.T) {
	for _, kind := range []string{"absent", "empty", "terminal", "partial", "symlink", "unsafe-parent", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host := t.TempDir()
			if err := os.Chmod(host, 0700); err != nil { // #nosec G302 -- The private fixture root must allow owner traversal.
				t.Fatal(err)
			}
			path := filepath.Join(host, APKRemovalPreparationRoot)
			if kind != "absent" {
				if err := os.MkdirAll(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			switch kind {
			case "terminal", "partial":
				if err := os.WriteFile(filepath.Join(path, kind+".json"), []byte("{}\n"), 0400); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(t.TempDir(), path); err != nil {
					t.Fatal(err)
				}
			case "unsafe-parent":
				if err := os.Chmod(filepath.Dir(path), 0777); err != nil { // #nosec G302 -- Exercise rejection of a writable ancestor inside the private test root.
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := verifyAPKRemovalPreparationDebtAt(ctx, host, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			if (err == nil) != (kind == "absent") {
				t.Fatalf("%s debt result: %v", kind, err)
			}
			if kind == "absent" {
				if _, err := os.Lstat(filepath.Join(host, "var")); !os.IsNotExist(err) {
					t.Fatal("read-only inspection created ancestry", err)
				}
			}
			if kind == "terminal" || kind == "partial" {
				root, err := os.OpenRoot(path)
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				raw, err := root.ReadFile(kind + ".json")
				if err != nil || string(raw) != "{}\n" {
					t.Fatal("inspection modified original debt", err)
				}
			}
		})
	}
}

func TestAPKPreparationDebtRejectsAncestryAppearance(t *testing.T) {
	host := t.TempDir()
	uid, gid := nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())
	before, err := captureAPKRemovalPreparationParents(host, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(host, APKRemovalPreparationRoot), 0700); err != nil {
		t.Fatal(err)
	}
	after, err := captureAPKRemovalPreparationParents(host, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if sameAPKDebtGateProof(before, after) {
		t.Fatal("new namespace retained an absence observation")
	}
}
