//go:build linux

package system

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/config"
)

func approvedMigrationProfileFixture(t *testing.T) (string, operatorConfigurationDecisions) {
	t.Helper()
	parent := t.TempDir()
	directory, flat := filepath.Join(parent, "config"), filepath.Join(parent, "legacy.conf")
	if err := os.WriteFile(flat, []byte("SYSWARDEN_INSTALL_PROFILE=unconfigured-v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (&config.Migrator{SourcePath: flat, OutputDir: directory}).Run(); err != nil {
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
	_, name, err := applyOperatorConfigurationRetention(directory, t.TempDir(), digest, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := readOperatorConfigurationDecisions(filepath.Dir(name))
	if err != nil || !decisions.paths[retainedMigrationProfilePath] || len(decisions.coreProfiles) != 1 {
		t.Fatalf("missing exact retained profile decision: %v", err)
	}
	return directory, decisions
}

func TestRemovalMigratedProfileNeedsExactRetainedCopy(t *testing.T) {
	for _, kind := range []string{"original", "name-only", "missing", "replacement", "edited"} {
		t.Run(kind, func(t *testing.T) {
			directory, approved := approvedMigrationProfileFixture(t)
			master := filepath.Join(directory, "config.toml")
			core := filepath.Join(directory, "modules", "00-core.toml")
			original, err := os.Stat(core)
			if err != nil {
				t.Fatal(err)
			}
			content, err := readSystemTestFileAt(directory, filepath.Join("modules", "00-core.toml"))
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "name-only":
				approved.coreProfiles = nil
			case "missing":
				if err := os.Remove(core); err != nil {
					t.Fatal(err)
				}
			case "replacement":
				if err := writeSystemTestFileAt(directory, filepath.Join("modules", "00-core.toml")+".new", content, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(core+".new", core); err != nil {
					t.Fatal(err)
				}
			case "edited":
				if err := os.WriteFile(core, []byte("[core]\ninstall_profile = 'standard-v1'\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err = retirePristineDefaultConfigurationWithRetention(directory, func() error { return nil }, approved.paths, approved.coreProfiles...)
			_, masterErr := os.Stat(master)
			if kind == "original" {
				after, coreErr := os.Stat(core)
				finished, readErr := readSystemTestFileAt(directory, filepath.Join("modules", "00-core.toml"))
				if err != nil || !errors.Is(masterErr, fs.ErrNotExist) || coreErr != nil || !os.SameFile(original, after) || readErr != nil || !bytes.Equal(finished, content) {
					t.Fatal("retirement did not preserve the approved original operator copy", err)
				}
			} else if err == nil || masterErr != nil {
				t.Fatal("ambiguous operator copy did not preserve the master", err)
			}
		})
	}
}

func TestRemovalMigratedProfileChangeInQuarantinePreservesMaster(t *testing.T) {
	for _, phase := range []string{"rename", "directory-sync"} {
		t.Run(phase, func(t *testing.T) {
			directory, approved := approvedMigrationProfileFixture(t)
			raw, err := readSystemTestFileAt(directory, "config.toml")
			if err != nil {
				t.Fatal(err)
			}
			held, err := pinRetainedMigrationProfile(directory, raw, approved.paths, approved.coreProfiles)
			if err != nil || held == nil {
				t.Fatal("cannot pin the original operator declaration", err)
			}
			defer held.close()
			root, err := openExistingPinnedServiceDirectory(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer root.close()
			before, err := root.root.Lstat("config.toml")
			if err != nil {
				t.Fatal(err)
			}
			core := filepath.Join(directory, "modules", "00-core.toml")
			content, err := readSystemTestFileAt(directory, filepath.Join("modules", "00-core.toml"))
			if err != nil {
				t.Fatal(err)
			}
			if err := writeSystemTestFileAt(directory, filepath.Join("modules", "00-core.toml")+".new", content, 0600); err != nil {
				t.Fatal(err)
			}
			err = quarantineAndRemoveServiceArtifactWithFinalCheck(root, "config.toml", false,
				func(dir *pinnedServiceDirectory, name string) (os.FileInfo, error) {
					if err := held.revalidate(directory); err != nil {
						return nil, err
					}
					return dir.root.Lstat(name)
				},
				func(fromFD int, from string, toFD int, to string, flags uint) error {
					if err := unix.Renameat2(fromFD, from, toFD, to, flags); err != nil {
						return err
					}
					if phase == "rename" && from == "config.toml" {
						return os.Rename(core+".new", core)
					}
					return nil
				},
				func() error {
					if phase == "directory-sync" {
						if err := os.Rename(core+".new", core); err != nil {
							return err
						}
					}
					return root.sync()
				},
				func() error { return held.revalidate(directory) })
			after, statErr := root.root.Lstat("config.toml")
			if err == nil || statErr != nil || !os.SameFile(before, after) {
				t.Fatal("a changed retained copy failed to restore the quarantined master", err, statErr)
			}
		})
	}
}
