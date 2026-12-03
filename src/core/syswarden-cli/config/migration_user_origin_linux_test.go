//go:build linux

package config

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrationUserPublicationRetryKeepsOriginalGeneration(t *testing.T) {
	for _, replace := range []bool{false, true} {
		name := "original"
		if replace {
			name = "independent-identical-file"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			m := &Migrator{SourcePath: filepath.Join(base, "legacy.conf"), OutputDir: filepath.Join(base, "config")}
			if err := os.WriteFile(m.SourcePath, []byte("SYSWARDEN_LAN_MODE=n\n"), 0600); err != nil {
				t.Fatal(err)
			}
			stopped := errors.New("stop before master publication")
			publish := publishMigrationFile
			func() {
				defer func() { publishMigrationFile = publish }()
				publishMigrationFile = func(dir, name string, artifact migrationArtifact) error {
					if name == "config.toml" {
						return stopped
					}
					return publish(dir, name, artifact)
				}
				if err := m.Run(); !errors.Is(err, stopped) {
					t.Fatalf("unexpected migration interruption: %v", err)
				}
			}()
			marker, err := readMigrationMarker(m.OutputDir)
			if err != nil || marker == nil || marker.PreserveUser || marker.InitialUser != "" || !validMigrationGeneration(marker.Generation) {
				t.Fatalf("missing original user creation transaction: %v", err)
			}
			userName := filepath.Join(m.OutputDir, "modules", userModuleName)
			data, err := configFixtureRoot(t, m.OutputDir).ReadFile(filepath.Join("modules", userModuleName))
			if err != nil || !DeclaresMigrationDefaults(data) {
				t.Fatal("missing generated user override", err)
			}
			if replace {
				alternate := filepath.Join(base, "operator-file")
				if err := configFixtureRoot(t, base).WriteFile("operator-file", data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(alternate, userName); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(userName)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.Run(); err != nil {
				t.Fatal(err)
			}
			after, err := os.Lstat(userName)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("retry replaced user override", err)
			}
			current, err := configFixtureRoot(t, m.OutputDir).ReadFile(filepath.Join("modules", userModuleName))
			if err != nil || !bytes.Equal(data, current) {
				t.Fatal("retry changed user override", err)
			}
			owned, err := migrationOwnsCurrentUserModule(m.OutputDir, marker)
			if err != nil || owned == replace {
				t.Fatal("user creation did not remain bound to original publication", err)
			}
			root, err := openConfigDirectory(m.OutputDir, false, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			master, err := root.Open("config.toml")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = master.Close() }()
			content, err := root.ReadFile("config.toml")
			if err != nil {
				t.Fatal(err)
			}
			_, proven, scope, err := GeneratedMigrationOriginGeneration(root, master, "config.toml", sha256.Sum256(content))
			want := marker.Generation
			if replace {
				want = unresolvedUserScope
			}
			if err != nil || !proven || scope != want {
				t.Fatal("master did not preserve exact user creation authority", err)
			}
		})
	}
}

func TestMigrationPreservesIdentityOfPreviouslyReadOnlyUserOverride(t *testing.T) {
	base := t.TempDir()
	m := &Migrator{SourcePath: filepath.Join(base, "legacy.conf"), OutputDir: filepath.Join(base, "config")}
	if err := os.MkdirAll(filepath.Join(m.OutputDir, "modules"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.SourcePath, []byte("SYSWARDEN_LAN_MODE=n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	user := filepath.Join(m.OutputDir, "modules", userModuleName)
	if err := os.WriteFile(user, []byte("# Explicit local settings.\n"), 0400); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(user)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Run(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(user)
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0400 {
		t.Fatal("migration changed the previously accepted read-only override", err)
	}
}

func TestFreshDefaultsResumeEarlierUnmarkedUserTemplateWithoutClaimingIt(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "config")
	modules := filepath.Join(directory, "modules")
	if err := os.MkdirAll(modules, 0700); err != nil {
		t.Fatal(err)
	}
	models, err := DefaultModularFileVariants(directory)
	if err != nil {
		t.Fatal(err)
	}
	const role = "modules/99-user.toml"
	// The previous fresh renderer emitted the same override bytes as the
	// embedded official v4.10.4 model. v4.02.8 has a different literal.
	previous := models[role][3]
	if previous != models[role][1] || previous == models[role][2] ||
		digestBytes([]byte(previous)) != "299dd527a3f7bf4845b0dddc961e6ba194d6cea8c6257c635b0ee13eb85abcaa" {
		t.Fatal("previous fresh user template differs from the historical reference")
	}
	if DeclaresGeneratedUserTemplate([]byte(previous)) || !DeclaresGeneratedUserTemplate([]byte(models[role][0])) {
		t.Fatal("current and historical fresh declarations are indistinguishable")
	}
	name := filepath.Join(directory, role)
	if err := os.WriteFile(name, []byte(previous), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureDefaults(directory); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(name)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("initialization replaced an earlier existing override", err)
	}
	root, err := openConfigDirectory(modules, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(userModuleName)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	data, err := root.ReadFile(userModuleName)
	if err != nil || string(data) != previous {
		t.Fatal("existing override was edited", err)
	}
	present, proven, _, err := GeneratedMigrationOriginGeneration(root, file, role, sha256.Sum256(data))
	if err != nil || present || proven {
		t.Fatal("initialization claimed an existing unmarked override", err)
	}
	if complete, err := ModularConfigurationComplete(directory); err != nil || !complete {
		t.Fatal("valid earlier fresh installation did not resume", err)
	}
}
