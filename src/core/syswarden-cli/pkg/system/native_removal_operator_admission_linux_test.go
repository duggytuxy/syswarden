//go:build linux

package system

import (
	"os"
	"path/filepath"
	"strings"
	"syswarden-cli/config"
	"testing"
)

func TestNativeRemovalOperatorAdmissionDistinguishesPristineAndUnreviewedConfiguration(t *testing.T) {
	for _, kind := range []string{"absent", "pristine", "custom-master", "supported-user", "unexpected", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			directory := filepath.Join(root, "config")
			records := filepath.Join(root, "syswarden-retired-v1/operator-configuration")
			if kind != "absent" {
				if err := os.Mkdir(directory, 0750); err != nil {
					t.Fatal(err)
				}
				models, err := config.DefaultModularFileModels(directory)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(directory, "config.toml"), []byte(models["config.toml"]), 0640); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				switch kind {
				case "custom-master":
					if err := os.WriteFile(filepath.Join(directory, "config.toml"), []byte("# Administrator configuration\noperator = true\n"), 0640); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
						t.Fatal(err)
					}
				case "supported-user":
					if err := os.Mkdir(filepath.Join(directory, "modules"), 0750); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(directory, "modules/99-user.toml"), []byte("operator = true\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "unexpected":
					if err := os.WriteFile(filepath.Join(directory, "operator.data"), []byte("preserve\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Remove(filepath.Join(directory, "config.toml")); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink("../outside", filepath.Join(directory, "config.toml")); err != nil {
						t.Fatal(err)
					}
				}
			}
			err := nativeRemovalOperatorAdmissionAt(directory, records)
			allowed := kind == "absent" || kind == "pristine" || kind == "supported-user"
			if (err == nil) != allowed {
				t.Fatal(kind, err)
			}
			if kind == "custom-master" && (!strings.Contains(err.Error(), "prepare-package-removal") || !strings.Contains(err.Error(), "--retain-operator-config")) {
				t.Fatal("bounded recovery direction missing", err)
			}
			if _, err := os.Lstat(records); !os.IsNotExist(err) {
				t.Fatal("inspection created retention state", err)
			}
			if kind == "custom-master" {
				raw, err := os.ReadFile(filepath.Join(directory, "config.toml")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil || string(raw) != "# Administrator configuration\noperator = true\n" {
					t.Fatal("inspection changed administrator configuration", err)
				}
			}
		})
	}
}

func TestNativeRemovalOperatorAdmissionRefusesAnEnumeratedMemberThatDisappears(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	if err := os.Mkdir(configDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(configDirectory, "config.toml")
	if err := os.WriteFile(file, []byte("# Independent administrator configuration.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	enumerated := false
	inspect := func(path string, _ bool, _ ...LegacyLogRetentionFile) (OperatorConfigurationRetentionPlan, error) {
		var plan OperatorConfigurationRetentionPlan
		parent, err := openExistingPinnedServiceDirectory(path)
		if err != nil {
			t.Fatal(err)
		}
		defer parent.close()
		items, err := readBoundedSharedRemovalEntries(parent.root)
		if err != nil || len(items) != 1 || items[0].Name() != "config.toml" {
			t.Fatalf("cannot enumerate the original master: %v", err)
		}
		enumerated = true
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		var total int64
		err = appendOperatorRetentionFile(&plan, parent, items[0].Name(), "config.toml", nil, &total)
		return plan, err
	}
	records := filepath.Join(root, "syswarden-retired-v1", "operator-configuration")
	err := nativeRemovalOperatorAdmissionUsing(configDirectory, records, inspect)
	if !enumerated || !os.IsNotExist(err) {
		t.Fatal("an incomplete observed configuration permitted native admission", err)
	}
}
