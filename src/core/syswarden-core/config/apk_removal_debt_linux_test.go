//go:build linux

package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPKRemovalDebtRetainsEveryAttempt(t *testing.T) {
	for _, kind := range []string{"absent", "empty", "original", "partial", "fake-closure", "symlink", "unsafe-parent", "unsafe-store", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host := t.TempDir()
			path := filepath.Join(host, APKRemovalRecoveryRoot)
			if err := os.Chmod(host, 0700); err != nil { // #nosec G302 -- The private fixture root must allow owner traversal.
				t.Fatal(err)
			}
			if kind != "absent" {
				if err := os.MkdirAll(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			switch kind {
			case "original", "partial", "fake-closure":
				name := map[string]string{"original": strings.Repeat("a", 64), "partial": ".original.pending", "fake-closure": "completed.json"}[kind]
				if err := os.WriteFile(filepath.Join(path, name), []byte("{}\n"), 0400); err != nil {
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
			case "unsafe-store":
				if err := os.Chmod(path, 0755); err != nil { // #nosec G302 -- Exercise rejection of a readable recovery store inside the private test root.
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := verifyAPKRemovalDebtAt(ctx, host, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			if (err == nil) != (kind == "absent" || kind == "empty") {
				t.Fatalf("%s: %v", kind, err)
			}
			if kind == "absent" {
				if _, err := os.Lstat(filepath.Join(host, "var")); !os.IsNotExist(err) {
					t.Fatal("inspection provisioned absent ancestry", err)
				}
			}
			if kind == "original" || kind == "partial" || kind == "fake-closure" {
				names, err := os.ReadDir(path)
				if err != nil || len(names) != 1 {
					t.Fatal("debt evidence changed", err)
				}
			}
		})
	}
}

func TestAPKRemovalDebtRejectsAbsentPathSubstitution(t *testing.T) {
	host := t.TempDir()
	uid, gid := nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())
	before, err := captureAPKRemovalDebtParents(host, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(host, APKRemovalRecoveryRoot), 0700); err != nil {
		t.Fatal(err)
	}
	after, err := captureAPKRemovalDebtParents(host, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if sameAPKDebtGateProof(before, after) {
		t.Fatal("absent ancestry became trusted without a new observation")
	}
	if err = verifyAPKRemovalDebtAt(nil, host, uid, gid); err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
		t.Fatal("missing context accepted")
	}
}
