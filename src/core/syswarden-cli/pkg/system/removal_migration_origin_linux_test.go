//go:build linux

package system

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syswarden-cli/config"
	"testing"

	"golang.org/x/sys/unix"
)

func migrateRemovalFixture(t *testing.T, keepUser bool) (string, os.FileInfo) {
	t.Helper()
	parent := t.TempDir()
	dir := filepath.Join(parent, "config")
	if err := os.MkdirAll(filepath.Join(dir, "modules"), 0700); err != nil {
		t.Fatal(err)
	}
	var user os.FileInfo
	if keepUser {
		models, err := config.DefaultModularFileModels(dir)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "modules/99-user.toml")
		if err := os.WriteFile(file, []byte(models["modules/99-user.toml"]), 0600); err != nil {
			t.Fatal(err)
		}
		user, err = os.Lstat(file)
		if err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(parent, "legacy.conf")
	if err := os.WriteFile(source, []byte("SYSWARDEN_LIST_SELECTOR_VERSION=2\nSYSWARDEN_LIST_CHOICE=3\nSYSWARDEN_INTERFACES=lo\nSYSWARDEN_LAN_MODE=y\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (&config.Migrator{SourcePath: source, OutputDir: dir}).Run(); err != nil {
		t.Fatal(err)
	}
	return dir, user
}

func TestMigrationRetirementPreservesExplicitModulesAndOriginalUserOverride(t *testing.T) {
	dir, originalUser := migrateRemovalFixture(t, true)
	plan, err := inspectOperatorConfigurationRetention(dir)
	if err != nil {
		t.Fatal(err)
	}
	retained := []string{"modules/10-network.toml", "modules/20-security.toml", "modules/99-user.toml"}
	var names []string
	originals := map[string][]byte{}
	for _, evidence := range plan.Files {
		relative := strings.TrimPrefix(evidence.Path, "/etc/syswarden/config/")
		names = append(names, relative)
		raw, err := readSystemTestFileAt(dir, relative)
		if err != nil || evidence.CreationProvenance {
			t.Fatal("incorrect operator origin", relative, err)
		}
		originals[relative] = raw
	}
	if !slices.Equal(names, retained) || bytes.Contains(originals[retained[0]], []byte("wireguard")) ||
		bytes.Contains(originals[retained[1]], []byte("enable_watchdog")) {
		t.Fatalf("operator selections contain generated fallbacks: %v", names)
	}
	guard := func() error { return nil }
	if err := retirePristineDefaultConfiguration(dir, guard); err == nil {
		t.Fatal("unreviewed original user override permitted retirement of its master")
	}
	accepted := map[string]bool{}
	for _, item := range plan.Files {
		accepted[item.Path] = true
	}
	if err := retirePristineDefaultConfigurationWithRetention(dir, guard, accepted); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.toml", "modules/00-core.toml", "modules/30-waap.toml", "modules/40-integrations.toml"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("generated artifact remains", name, err)
		}
	}
	for _, name := range retained {
		current, err := readSystemTestFileAt(dir, name)
		if err != nil || !bytes.Equal(current, originals[name]) {
			t.Fatal("operator module changed", name, err)
		}
	}
	userPath := filepath.Join(dir, "modules/99-user.toml")
	currentUser, err := os.Lstat(userPath)
	if err != nil || !os.SameFile(originalUser, currentUser) {
		t.Fatal("pre-existing exact-template user override lost its original inode", err)
	}
	if _, err := unix.Getxattr(userPath, "user.syswarden.migration-origin-v1", nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.EOPNOTSUPP) {
		t.Fatal("pre-existing operator file acquired a creation claim", err)
	}
}

func TestMigrationRetirementRejectsMissingOrCopiedGeneration(t *testing.T) {
	for _, kind := range []string{"missing", "copied", "edited", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			dir, _ := migrateRemovalFixture(t, false)
			file := filepath.Join(dir, "modules/30-waap.toml")
			data, err := readSystemTestFileAt(dir, "modules/30-waap.toml")
			if err != nil {
				t.Fatal(err)
			}
			const attribute = "user.syswarden.migration-origin-v1"
			switch kind {
			case "missing":
				if err := unix.Removexattr(file, attribute); err != nil {
					t.Fatal(err)
				}
			case "copied":
				var buffer [1024]byte
				size, err := unix.Getxattr(file, attribute, buffer[:])
				if err != nil {
					t.Fatal(err)
				}
				other := filepath.Join(dir, "modules/replacement")
				if err := writeSystemTestFileAt(dir, "modules/replacement", data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := unix.Setxattr(other, attribute, buffer[:size], unix.XATTR_CREATE); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(other, file); err != nil {
					t.Fatal(err)
				}
			case "edited":
				if err := writeSystemTestFileAt(dir, "modules/30-waap.toml", append(data, []byte("\n# Administrator annotation.\n")...), 0600); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := chmodSystemTestPathAt(dir, "modules/30-waap.toml", 0640); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := inspectOperatorConfigurationRetention(dir); err == nil {
				t.Fatal("unproven migration defaults became an approvable operator file")
			}
			if err := retirePristineDefaultConfiguration(dir, func() error { return nil }); err == nil {
				t.Fatal("unproven generated file permitted retirement")
			}
			for _, name := range []string{"config.toml", "modules/00-core.toml", "modules/30-waap.toml", "modules/99-user.toml"} {
				if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
					t.Fatal("preflight changed a live package or administrator file", name, err)
				}
			}
		})
	}
}

func TestMigrationRetirementAdmissionRecoversExactPreviouslyRetainedUserOverride(t *testing.T) {
	seed, _ := migrateRemovalFixture(t, false)
	content, err := readSystemTestFileAt(seed, filepath.Join("modules", "99-user.toml"))
	if err != nil || !config.DeclaresMigrationDefaults(content) {
		t.Fatal("missing original generated template", err)
	}
	parent := t.TempDir()
	directory := filepath.Join(parent, "config")
	if err := os.MkdirAll(filepath.Join(directory, "modules"), 0700); err != nil {
		t.Fatal(err)
	}
	user := filepath.Join(directory, "modules", "99-user.toml")
	if err := writeSystemTestFileAt(directory, filepath.Join("modules", "99-user.toml"), content, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(user)
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(parent, "legacy.conf")
	if err := os.WriteFile(legacy, []byte("SYSWARDEN_LAN_MODE=n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (&config.Migrator{SourcePath: legacy, OutputDir: directory}).Run(); err != nil {
		t.Fatal(err)
	}
	plan, err := inspectOperatorConfigurationRetention(directory)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := OperatorConfigurationRetentionPlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	guard := func() error { return nil }
	_, path, err := applyOperatorConfigurationRetention(directory, t.TempDir(), digest, guard)
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := readOperatorConfigurationDecisions(filepath.Dir(path))
	if err != nil || !decisions.paths[retainedMigrationUserPath] {
		t.Fatal("missing durable retention decision", err)
	}
	if err := retirePristineDefaultConfigurationWithRetention(directory, guard, decisions.paths); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(directory, "config.toml")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("master has not retired", err)
	}
	empty := filepath.Join(t.TempDir(), "syswarden-retired-v1", "operator-configuration")
	if err := nativeRemovalOperatorAdmissionAt(directory, empty); err == nil {
		t.Fatal("missing decision granted native admission")
	}
	if err := nativeRemovalOperatorAdmissionAt(directory, filepath.Dir(path)); err != nil {
		t.Fatal("the independently acknowledged override cannot resume native admission after master retirement", err)
	}
	after, err := os.Lstat(user)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("previously existing operator file changed", err)
	}
	sibling := filepath.Join(parent, "identical-user")
	if err := writeSystemTestFileAt(parent, "identical-user", content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(sibling, user); err != nil {
		t.Fatal(err)
	}
	if err := nativeRemovalOperatorAdmissionAt(directory, filepath.Dir(path)); err == nil {
		t.Fatal("the decision authenticated an independent replacement")
	}
	if remaining, err := readSystemTestFileAt(directory, filepath.Join("modules", "99-user.toml")); err != nil || !bytes.Equal(remaining, content) {
		t.Fatal("failed admission changed administrator content", err)
	}
}

func TestFreshUserTemplateWithoutCreationProofKeepsRetirementIncomplete(t *testing.T) {
	for _, scenario := range []string{"user-only", "all-origins-unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "config")
			if err := config.EnsureDefaults(directory); err != nil {
				t.Fatal(err)
			}
			files, err := config.DefaultModularFileModels(directory)
			if err != nil {
				t.Fatal(err)
			}
			for name := range files {
				if scenario == "user-only" && name != "modules/99-user.toml" {
					continue
				}
				err := unix.Removexattr(filepath.Join(directory, name), "user.syswarden.migration-origin-v1")
				if err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.EOPNOTSUPP) {
					t.Fatal(err)
				}
			}
			if _, err := inspectOperatorConfigurationRetention(directory); err == nil {
				t.Fatal("unproven fresh user template became an operator retention decision")
			}
			if err := retirePristineDefaultConfiguration(directory, func() error { return nil }); err == nil {
				t.Fatal("unproven fresh user template permitted complete retirement")
			}
			for name, content := range files {
				current, err := readSystemTestFileAt(directory, name)
				if err != nil || string(current) != content {
					t.Fatal("a failed complete preflight changed the existing inventory", name, err)
				}
			}
			if scenario == "all-origins-unavailable" {
				records := filepath.Join(filepath.Dir(directory), "syswarden-retired-v1/operator-configuration")
				err := nativeRemovalOperatorAdmissionAt(directory, records)
				if err == nil || !strings.Contains(err.Error(), "dedicated configuration volume procedure") {
					t.Fatalf("native admission did not identify the manual preservation procedure: %v", err)
				}
				// The operator has taken the entire configuration out of the live
				// namespace. This models the exposed empty directory after detaching
				// its dedicated volume, while leaving the original files untouched.
				preserved := filepath.Join(t.TempDir(), "operator-archive")
				if err := os.Rename(directory, preserved); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(directory, 0700); err != nil {
					t.Fatal(err)
				}
				if err := nativeRemovalOperatorAdmissionAt(directory, records); err != nil {
					t.Fatalf("empty underlying configuration was refused: %v", err)
				}
				for name, content := range files {
					current, err := readSystemTestFileAt(preserved, name)
					if err != nil || string(current) != content {
						t.Fatalf("native admission changed preserved %s: %v", name, err)
					}
				}
				if err := writeSystemTestFileAt(directory, "administrator-file", nil, 0600); err != nil {
					t.Fatal(err)
				}
				if err := nativeRemovalOperatorAdmissionAt(directory, records); err == nil {
					t.Fatal("nonempty underlying configuration obtained automatic admission")
				}
			}
		})
	}
}
