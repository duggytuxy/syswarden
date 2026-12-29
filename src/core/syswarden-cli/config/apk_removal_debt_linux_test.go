//go:build linux

package config

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func configFixtureOwnerGID(t *testing.T) uint32 {
	t.Helper()
	gid, err := activationOwnerUID(int64(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	return gid
}

func TestAPKRemovalDebtRetainsEveryAttempt(t *testing.T) {
	for _, kind := range []string{"absent", "empty", "original", "partial", "fake-closure", "symlink", "unsafe-parent", "unsafe-store", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			host := t.TempDir()
			path := filepath.Join(host, APKRemovalRecoveryRoot)
			if err := configFixtureRoot(t, host).Chmod(".", 0700); err != nil { // #nosec G302 -- [0700] Give the temporary host private traversal and write access for recovery debt fixtures.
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
				if err := configFixtureRoot(t, host).Chmod(filepath.Dir(strings.TrimPrefix(APKRemovalRecoveryRoot, "/")), 0777); err != nil { // #nosec G302 -- [0777] Use a world-writable recovery parent to test rejection of unsafe ancestry.
					t.Fatal(err)
				}
			case "unsafe-store":
				if err := configFixtureRoot(t, host).Chmod(strings.TrimPrefix(APKRemovalRecoveryRoot, "/"), 0755); err != nil { // #nosec G302 -- [0755] Expose the recovery directory to other users to test the private store requirement.
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err := verifyAPKRemovalDebtAt(ctx, host, activationFixtureOwnerUID(t), configFixtureOwnerGID(t))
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
	uid, gid := activationFixtureOwnerUID(t), configFixtureOwnerGID(t)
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

func TestAPKRemovalDebtConsumersRemainIdentical(t *testing.T) {
	for _, name := range []string{"apk_removal_debt_linux.go", "apk_update_debt_linux.go", "apk_update_debt_types_linux.go", "apk_update_plan_debt_linux.go", "apk_hook_directory_origin_linux.go", "apk_historical_managed_hook_linux.go", "native_update_debt_linux.go"} {
		cli, err := configFixtureRoot(t, ".").ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		core, err := configFixtureRoot(t, "../../syswarden-core/config").ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if name == "apk_removal_debt_linux.go" {
			// Each binary imports the reader from its own Go module.
			cliImport := []byte(`"syswarden-cli/pkg/preparationdebt"`)
			coreImport := []byte(`"syswarden-core/pkg/preparationdebt"`)
			if bytes.Count(cli, cliImport) != 1 || bytes.Count(core, coreImport) != 1 {
				t.Fatal("missing module-local APK preparation debt reader")
			}
			core = bytes.Replace(core, coreImport, cliImport, 1)
		}
		if !bytes.Equal(cli, core) {
			t.Fatal("CLI and core APK removal debt contracts differ", name)
		}
	}
}
