package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/viper"
)

func configFixtureRoot(t *testing.T, directory string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func TestMigrationProjectsOnlyExplicitOperatorSettings(t *testing.T) {
	m := &Migrator{OutputDir: t.TempDir()}
	for _, input := range []map[string]string{
		{},
		{"SYSWARDEN_LIST_CHOICE": "4", "SYSWARDEN_LAN_MODE": "n", "SYSWARDEN_ENTERPRISE_MODE": "y"},
		{"SYSWARDEN_INSTALL_PROFILE": UnconfiguredInstallProfile, "SYSWARDEN_ENABLE_GEO": "y"},
		{"SYSWARDEN_HA_ENABLED": "y", "SYSWARDEN_ALLOW_MONITORS": "n"},
	} {
		raw, err := normalizeHistoricalLegacyMap(input)
		if err != nil {
			t.Fatal(err)
		}
		master, err := m.masterConfigContent(raw)
		if err != nil {
			t.Fatal(err)
		}
		original, err := m.renderModules(raw)
		if err != nil {
			t.Fatal(err)
		}
		projected := append([]renderedModule(nil), original...)
		keys := migrationOperatorKeys(input)
		projectedMaster, err := m.projectMigrationDocuments(master, projected, keys)
		if err != nil {
			t.Fatal(err)
		}
		// An existing administrator's higher-priority module must still win.
		tail := renderedModule{name: userModuleName, content: "[core]\nlog_level = 'DEBUG'\n"}
		merged := func(master string, modules []renderedModule) map[string]any {
			v := viper.New()
			v.SetConfigType("toml")
			setDefaults(v, m.OutputDir)
			for _, document := range append([]renderedModule{{content: master}}, append(modules, tail)...) {
				if err := v.MergeConfig(strings.NewReader(document.content)); err != nil {
					t.Fatal(err)
				}
			}
			return v.AllSettings()
		}
		if !reflect.DeepEqual(merged(master, original), merged(projectedMaster, projected)) {
			t.Fatal("projecting ownership changed the effective settings")
		}
		chosen := map[string]struct{}{}
		for _, module := range projected {
			if module.generatedOnly {
				continue
			}
			if !strings.HasPrefix(module.content, migratedOperatorHeader) {
				t.Fatal("operator projection lacks its template distinction")
			}
			doc, err := parseTOMLDocument([]byte(module.content), "modules/"+module.name)
			if err != nil {
				t.Fatal(err)
			}
			flattenTOMLKeys("", doc, chosen)
		}
		if len(chosen) != len(keys) {
			t.Fatalf("projected %d operator keys, want %d", len(chosen), len(keys))
		}
		for key := range chosen {
			if !keys[key] {
				t.Fatalf("fallback was retained as operator setting %s", key)
			}
		}
	}
	if _, _, err := partitionMigrationFields("", map[string]any{"drift": 1}, map[string]any{"drift": 2}, nil); err == nil {
		t.Fatal("unattributed value differing from the renderer was accepted as a fallback")
	}
}

func TestMigrationResumesOriginalVersionOnePublication(t *testing.T) {
	root := t.TempDir()
	m := &Migrator{SourcePath: filepath.Join(root, "previous.conf"), OutputDir: filepath.Join(root, "config")}
	if err := os.WriteFile(m.SourcePath, []byte("SYSWARDEN_LAN_MODE=n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stopped := errors.New("stop before publication")
	publish := publishMigrationFile
	func() {
		defer func() { publishMigrationFile = publish }()
		publishMigrationFile = func(string, string, migrationArtifact) error { return stopped }
		if err := m.Run(); !errors.Is(err, stopped) {
			t.Fatalf("unexpected migration interruption: %v", err)
		}
	}()
	marker, err := readMigrationMarker(m.OutputDir)
	if err != nil || marker == nil || marker.State != migrationPublishing {
		t.Fatalf("missing publishing marker: %v", err)
	}
	// Reconstruct a pre-upgrade transaction from the original renderer.
	old := map[string]string{"SYSWARDEN_LAN_MODE": "n"}
	master, err := m.masterConfigContent(old)
	if err != nil {
		t.Fatal(err)
	}
	modules, err := m.renderModules(old)
	if err != nil {
		t.Fatal(err)
	}
	marker.Version = 1
	marker.Generation = ""
	marker.ArtifactSHA256 = map[string]string{"config.toml": digestBytes([]byte(master))}
	for _, module := range modules {
		marker.ArtifactSHA256["modules/"+module.name] = digestBytes([]byte(module.content))
	}
	if err := writeMigrationMarker(m.OutputDir, marker, true); err != nil {
		t.Fatal(err)
	}
	conflict := filepath.Join(m.OutputDir, "modules", "20-security.toml")
	const admin = "[security.l2]\nlan_mode = true\n"
	if err := os.WriteFile(conflict, []byte(admin), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(conflict)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Run(); err == nil {
		t.Fatal("old transaction took over a conflicting administrator file")
	}
	after, err := os.Stat(conflict)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("old transaction replaced the conflicting inode: %v", err)
	}
	if contents, err := configFixtureRoot(t, m.OutputDir).ReadFile(filepath.Join("modules", "20-security.toml")); err != nil || string(contents) != admin {
		t.Fatalf("old transaction changed administrator contents: %v", err)
	}
	if err := os.Rename(conflict, filepath.Join(root, "retained.toml")); err != nil {
		t.Fatal(err)
	}
	if err := m.Run(); err != nil {
		t.Fatal(err)
	}
	if err := verifyMigrationArtifacts(m.OutputDir, marker.ArtifactSHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.SourcePath + ".migrated"); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationPreservesOccupiedOperatorModule(t *testing.T) {
	for _, scenario := range []string{"different", "symlink", "same bytes"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			source := filepath.Join(root, "previous.conf")
			out := filepath.Join(root, "config")
			dir := filepath.Join(out, "modules")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(source, []byte("SYSWARDEN_LAN_MODE=n\n"), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "20-security.toml")
			payload := "[security.l2]\nlan_mode = true\n"
			target := path
			if scenario == "symlink" {
				target = filepath.Join(root, "original.toml")
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "same bytes" {
				projection := map[string]any{"security": map[string]any{"l2": map[string]any{"lan_mode": false}}}
				encoded, err := toml.Marshal(projection)
				if err != nil {
					t.Fatal(err)
				}
				payload = migratedOperatorHeader + string(encoded)
			}
			if err := os.WriteFile(target, []byte(payload), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			err = (&Migrator{SourcePath: source, OutputDir: out}).Run()
			if (err == nil) != (scenario == "same bytes") {
				t.Fatalf("unexpected migration result: %v", err)
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("the original destination changed: %v", err)
			}
			relativeTarget, err := filepath.Rel(root, target)
			if err != nil {
				t.Fatal(err)
			}
			actual, err := configFixtureRoot(t, root).ReadFile(relativeTarget)
			if err != nil || string(actual) != payload {
				t.Fatalf("administrator contents changed: %v", err)
			}
		})
	}
}
