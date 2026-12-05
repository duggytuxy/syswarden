//go:build linux

package security

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHardeningQuarantineKeepsOccupiedLiveNameAndOriginal(t *testing.T) {
	for _, kind := range []string{"file", "link", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			const name = "policy"
			reserved := hardeningQuarantineName(name)
			create := func(value string) error {
				switch kind {
				case "file":
					// Identical bytes cannot distinguish the two owners.
					return root.WriteFile(name, []byte("same settings\n"), 0600)
				case "link":
					return root.Symlink(value, name)
				default:
					if err := root.Mkdir(name, 0700); err != nil {
						return err
					}
					return root.WriteFile(filepath.Join(name, "settings"), []byte(value), 0600)
				}
			}
			if err := create("original"); err != nil {
				t.Fatal(err)
			}
			original, err := root.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			var administrator os.FileInfo
			rename := func(oldDir int, oldName string, newDir int, newName string, flags uint) error {
				if err := unix.Renameat2(oldDir, oldName, newDir, newName, flags); err != nil {
					return err
				}
				if oldName == name && newName == reserved && administrator == nil {
					if err := create("administrator"); err != nil {
						return err
					}
					administrator, err = root.Lstat(name)
					return err
				}
				return nil
			}
			remove := func() error {
				flags := 0
				if kind == "directory" {
					flags = unix.AT_REMOVEDIR
				}
				return quarantineAndRemoveHardeningArtifactUsing(root, name, true, flags, (*os.Root).Lstat, rename, syncSecurityDirectory)
			}
			checkConflict := func(err error) {
				t.Helper()
				if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), filepath.Join(dir, name)) || !strings.Contains(err.Error(), filepath.Join(dir, reserved)) {
					t.Fatalf("expected an incomplete rollback naming both paths, got %v", err)
				}
			}
			check := func(path string, want os.FileInfo, value string) {
				t.Helper()
				info, err := root.Lstat(path)
				if err != nil || want == nil || !os.SameFile(info, want) || info.Mode() != want.Mode() {
					t.Fatalf("identity or mode changed at %s: %v", path, err)
				}
				switch kind {
				case "link":
					target, err := root.Readlink(path)
					if err != nil || target != value {
						t.Fatal("unexpected retained link", path, target, err)
					}
				default:
					if kind == "directory" {
						path = filepath.Join(path, "settings")
					} else {
						value = "same settings\n"
					}
					content, err := root.ReadFile(path)
					if err != nil || string(content) != value {
						t.Fatal("unexpected retained contents", path, err)
					}
				}
			}
			checkConflict(remove())
			check(name, administrator, "administrator")
			check(reserved, original, "original")
			checkConflict(remove())
			check(name, administrator, "administrator")
			check(reserved, original, "original")
			if err := root.Rename(name, "saved-by-operator"); err != nil {
				t.Fatal(err)
			}
			checkConflict(remove())
			check("saved-by-operator", administrator, "administrator")
			check(reserved, original, "original")
		})
	}
}

func TestHardeningQuarantineLimitsAndIndependentNames(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	first := strings.Repeat("x", 254) + "a"
	second := strings.Repeat("x", 254) + "b"
	pending, other := hardeningQuarantineName(first), hardeningQuarantineName(second)
	if pending == other || len(pending) > 54 || len(other) > 54 {
		t.Fatal("quarantine names are not specific and bounded")
	}
	for _, file := range []string{first, second, pending} {
		if err := root.WriteFile(file, []byte(file), 0600); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(name string) error {
		return quarantineAndRemoveHardeningArtifactUsing(root, name, true, 0, (*os.Root).Lstat, unix.Renameat2, syncSecurityDirectory)
	}
	if err := remove(first); !errors.Is(err, fs.ErrExist) {
		t.Fatal("pre-existing quarantine was accepted", err)
	}
	if err := remove(second); err != nil {
		t.Fatal("unrelated quarantine blocked ordinary removal", err)
	}
	for _, name := range []string{first, pending} {
		content, err := root.ReadFile(name)
		if err != nil || string(content) != name {
			t.Fatal("pre-existing entry changed", err)
		}
	}
	for _, name := range []string{second, other} {
		if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("ordinary retirement left an entry", err)
		}
	}
}

func TestCISRemovalRetainsRecreatedActivePolicyDuringRollback(t *testing.T) {
	host := hardeningTestHost(t, hardeningExecutor{})
	policy := cisRemovalPolicies()[0]
	active := writeCISRemovalFixture(t, host, policy.path, policy.expectedContent[0], 0600)
	inactive, err := host.path(policy.quarantinePath)
	if err != nil {
		t.Fatal(err)
	}
	first, err := os.Lstat(active)
	if err != nil {
		t.Fatal(err)
	}
	const replacement = "# administrator configuration\n"
	var later os.FileInfo
	rename := func(oldDir int, oldName string, newDir int, newName string, flags uint) error {
		if err := unix.Renameat2(oldDir, oldName, newDir, newName, flags); err != nil {
			return err
		}
		if oldName == filepath.Base(active) && newName == filepath.Base(inactive) && later == nil {
			if err := writeHardeningFixtureFile(active, []byte(replacement), 0600); err != nil {
				return err
			}
			later, err = os.Lstat(active)
			return err
		}
		return nil
	}
	for _, perform := range []hardeningArtifactRename{rename, unix.Renameat2} {
		err := removeExactCISHardeningPoliciesForRemovalOn(host, perform)
		if err == nil || !strings.Contains(err.Error(), filepath.Base(active)) || !strings.Contains(err.Error(), filepath.Base(inactive)) {
			t.Fatalf("retained policy was not reported with both names: %v", err)
		}
		info, err := os.Lstat(active)
		if err != nil || later == nil || !os.SameFile(later, info) {
			t.Fatal("active administrator inode changed", err)
		}
		content, err := readHardeningFixtureFile(active)
		if err != nil || string(content) != replacement {
			t.Fatal("active administrator contents changed", err)
		}
		info, err = os.Lstat(inactive)
		if err != nil || !os.SameFile(first, info) {
			t.Fatal("quarantined original inode changed", err)
		}
		content, err = readHardeningFixtureFile(inactive)
		if err != nil || string(content) != string(policy.expectedContent[0]) {
			t.Fatal("quarantined policy contents changed", err)
		}
	}
}

func TestAutomaticUpdateCreatedLinkCannotIgnorePendingQuarantine(t *testing.T) {
	host := hardeningTestHost(t, hardeningExecutor{})
	const timer = "fixture.timer"
	unit, err := host.path("/usr/lib/systemd/system/" + timer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(unit), 0750); err != nil {
		t.Fatal(err)
	}
	if err := writeHardeningFixtureFile(unit, []byte("[Timer]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	snapshot, err := resolveOfflineAutomaticUpdateTimer(host, timer)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.linkCreated = true
	active, err := host.path(snapshot.linkLogical)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(active)
	if err := os.MkdirAll(dir, 0750); err != nil {
		t.Fatal(err)
	}
	inactive := filepath.Join(dir, hardeningQuarantineName(filepath.Base(active)))
	if err := os.Symlink(snapshot.linkTarget, inactive); err != nil {
		t.Fatal(err)
	}
	original, err := os.Lstat(inactive)
	if err != nil {
		t.Fatal(err)
	}
	err = restoreOfflineAutomaticUpdateLinkUsing(host, snapshot, unix.Renameat2)
	if !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), inactive) {
		t.Fatalf("missing link hid the retained quarantine: %v", err)
	}
	current, err := os.Lstat(inactive)
	if err != nil || !os.SameFile(original, current) {
		t.Fatal("pending symlink changed", err)
	}
	if _, err := os.Lstat(active); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("active name unexpectedly appeared", err)
	}
}
