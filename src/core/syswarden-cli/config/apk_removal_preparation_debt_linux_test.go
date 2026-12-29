//go:build linux

package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPKPreparationDebtRefusesEveryCreatedNamespace(t *testing.T) {
	for _, kind := range []string{"absent", "empty", "terminal", "partial", "symlink", "unsafe-parent", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host := t.TempDir()
			if err := configFixtureRoot(t, host).Chmod(".", 0700); err != nil { // #nosec G302 -- [0700] Give the temporary host private traversal and write access for preparation debt fixtures.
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
				if err := configFixtureRoot(t, host).Chmod(filepath.Dir(strings.TrimPrefix(APKRemovalPreparationRoot, "/")), 0777); err != nil { // #nosec G302 -- [0777] Make the preparation parent world-writable to test refusal of unsafe ancestry.
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := verifyAPKRemovalPreparationDebtAt(ctx, host, activationFixtureOwnerUID(t), configFixtureOwnerGID(t))
			if (err == nil) != (kind == "absent") {
				t.Fatalf("%s debt result: %v", kind, err)
			}
			if kind == "absent" {
				if _, err := os.Lstat(filepath.Join(host, "var")); !os.IsNotExist(err) {
					t.Fatal("read-only inspection created ancestry", err)
				}
			}
			if kind == "terminal" || kind == "partial" {
				raw, err := configFixtureRoot(t, path).ReadFile(kind + ".json")
				if err != nil || string(raw) != "{}\n" {
					t.Fatal("inspection modified original debt", err)
				}
			}
		})
	}
}

func TestAPKPreparationDebtRejectsAncestryAppearance(t *testing.T) {
	host := t.TempDir()
	uid, gid := activationFixtureOwnerUID(t), configFixtureOwnerGID(t)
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
