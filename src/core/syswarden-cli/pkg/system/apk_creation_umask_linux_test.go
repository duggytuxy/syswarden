//go:build linux

package system

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Umask is process-wide. Only an isolated copy of this test binary changes it.
func apkCreationPrivateUmaskChild(t *testing.T) bool {
	t.Helper()
	const variable = "SYSWARDEN_APK_CREATION_UMASK_CHILD"
	if os.Getenv(variable) == t.Name() {
		syscall.Umask(0077)
		return true
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "-test.run=^"+t.Name()+"$") // #nosec G204 -- current test binary and fixed top-level regression name
	command.Env = append(os.Environ(), variable+"="+t.Name())
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("isolated private umask regression: %v: %s", err, output)
	}
	return false
}

func TestAPKRecoveryCreationPreservesExactModesUnderPrivateUmask(t *testing.T) {
	if !apkCreationPrivateUmaskChild(t) {
		return
	}
	base, _, expected := standalonePayloadFixture(t)
	source, backups := filepath.Join(base, "syswarden"), filepath.Join(base, "backups")
	saved, err := preserveAPKPayload(source, backups, expected, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{".": 0750, "bin": 0750, "bin/syswarden-cli": 0750, "signatures.json": 0640} {
		info, err := os.Lstat(filepath.Join(saved, name))
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("recovery metadata %s: %v, %v", name, info, err)
		}
	}
	if info, err := os.Lstat(filepath.Dir(saved)); err != nil || info.Mode() != os.ModeDir|0700 {
		t.Fatal("recovery parent lost private permissions", info, err)
	}
	if again, err := preserveAPKPayload(source, backups, expected, nil); err != nil || again != saved {
		t.Fatal("exact recovery copy was not reusable", again, err)
	}
	bin := filepath.Join(saved, "bin")
	if err := os.Chmod(bin, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	before, err := os.Lstat(bin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := preserveAPKPayload(source, backups, expected, nil); err == nil {
		t.Fatal("changed preexisting recovery directory was adopted")
	}
	after, err := os.Lstat(bin)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Fatal("refusal repaired or replaced existing recovery evidence", err)
	}
}

func TestAPKFreshParentCreationPreservesInheritedModesUnderPrivateUmask(t *testing.T) {
	if !apkCreationPrivateUmaskChild(t) {
		return
	}
	for _, inherited := range []bool{false, true} {
		t.Run(fmt.Sprintf("inherited-%t", inherited), func(t *testing.T) {
			root := freshAPKFixture(t, inherited)
			original := map[string]os.FileInfo{}
			if inherited {
				for _, name := range []string{"usr/local", "usr/local/bin"} {
					path := filepath.Join(root, name)
					if err := os.Chmod(path, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
						t.Fatal(err)
					}
					info, err := os.Lstat(path)
					if err != nil {
						t.Fatal(err)
					}
					original[name] = info
				}
			}
			if err := stageFreshAPKLaunchersAt(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			freshAPKFixtureCommit(t, root, false)
			if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"usr/local", "usr/local/bin"} {
				info, err := os.Lstat(filepath.Join(root, name))
				want := os.FileMode(0755)
				if inherited {
					want = 0700
				}
				if err != nil || info.Mode() != os.ModeDir|want {
					t.Fatal("created or inherited launcher mode changed", name, info, err)
				}
				if inherited && !os.SameFile(original[name], info) {
					t.Fatal("inherited launcher directory was replaced", name)
				}
			}
			freshAPKFixtureBarrier(t, root)
			if err := retireAPKLaunchersForRemovalAt(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			for name, before := range original {
				after, err := os.Lstat(filepath.Join(root, name))
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatal("removal changed inherited launcher directory", name, err)
				}
			}
		})
	}
}

func TestAPKFreshParentPublicationRejectsReplacementBeforeReceipt(t *testing.T) {
	for _, fixture := range []struct {
		kind string
		mode os.FileMode
	}{
		{"directory", 0700},
		{"directory", 0755},
		{"symlink", 0700},
		{"symlink", 0755},
	} {
		t.Run(fmt.Sprintf("%s-%04o", fixture.kind, fixture.mode), func(t *testing.T) {
			root := freshAPKFixture(t, false)
			if err := stageFreshAPKLaunchersAt(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			freshAPKFixtureCommit(t, root, false)
			path := filepath.Join(root, "usr/local")
			retained := filepath.Join(root, "usr/retained-created-parent")
			external := t.TempDir()
			// TempDir permissions depend on the caller umask. Set the adversarial
			// fixture explicitly and prove that refusal preserves its identity.
			if err := os.Chmod(external, fixture.mode); err != nil { // #nosec G302 -- Exact adversarial directory metadata is required inside the private test fixture.
				t.Fatal(err)
			}
			externalBefore, err := os.Lstat(external)
			if err != nil || externalBefore.Mode() != os.ModeDir|fixture.mode {
				t.Fatal("unexpected unrelated directory fixture", externalBefore, err)
			}
			var replacement os.FileInfo
			called := false
			fault := func(point string) error {
				if point != "after-parent-metadata-usr/local" {
					return nil
				}
				if called {
					t.Fatal("repeated directory metadata publication")
				}
				called = true
				if err := os.Rename(path, retained); err != nil {
					return err
				}
				var err error
				if fixture.kind == "directory" {
					err = os.Mkdir(path, 0700)
				} else {
					err = os.Symlink(external, path)
				}
				if err != nil {
					return err
				}
				replacement, err = os.Lstat(path)
				return err
			}
			if err := completeFreshAPKLaunchersAt(t.Context(), root, fault); err == nil || !called {
				t.Fatal("replacement acquired successful launcher ownership", err, called)
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(replacement, after) || replacement.Mode() != after.Mode() {
				t.Fatal("refusal changed replacement directory or alias", err)
			}
			if info, err := os.Lstat(retained); err != nil || info.Mode() != os.ModeDir|0755 {
				t.Fatal("original created directory was lost or changed", info, err)
			}
			if info, err := os.Lstat(external); err != nil || !os.SameFile(externalBefore, info) || info.Mode() != externalBefore.Mode() {
				t.Fatal("refusal changed unrelated symlink target", info, err)
			}
			state := filepath.Join(root, "var/backups/syswarden-apk-launchers-v1")
			if _, err := os.Lstat(filepath.Join(state, "pending.json")); err != nil {
				t.Fatal("incomplete creation lost its recovery intent", err)
			}
			if _, err := os.Lstat(filepath.Join(state, "current.json")); !os.IsNotExist(err) {
				t.Fatal("incomplete creation published active ownership", err)
			}
		})
	}
}
