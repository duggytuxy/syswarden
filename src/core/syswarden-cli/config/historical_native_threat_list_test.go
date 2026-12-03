package config

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoricalNativeThreatList(t *testing.T) {
	for _, tc := range []struct {
		name, choice, version string
		retired, invalid      bool
	}{
		{"standard", "1", "", false, false},
		{"retired", "2", "", true, true},
		{"marked-legacy-retired", "2", "1", true, true},
		{"custom", "3", "", false, false},
		{"none", "4", "", false, false},
		{"versioned-standard", "1", "2", false, false},
		{"versioned-custom", "2", "2", true, true},
		{"versioned-none", "3", "2", false, true},
		{"invalid-current", "4", "2", false, true},
	} {
		for _, format := range []string{"modular", "flat"} {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				modules := filepath.Join(root, "modules")
				flat := filepath.Join(root, "syswarden-auto.conf")
				write := func(path, data string) {
					t.Helper()
					if err := os.WriteFile(path, []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
				var path, data string
				if format == "modular" {
					if err := os.Mkdir(modules, 0700); err != nil {
						t.Fatal(err)
					}
					write(filepath.Join(root, "config.toml"), "schema_version=1\n[core]\nhardening_enabled='historical operator input'\n")
					write(filepath.Join(modules, "10-network.toml"), "[network.blocklists]\nlist_choice='2'\n")
					// A stale flat source must never supply a replacement.
					write(flat, "SYSWARDEN_LIST_CHOICE=2\n")
					path = filepath.Join(modules, "99-user.toml")
					data = "[network.blocklists]\ncustom_hash='" + strings.Repeat("a", 64) + "'\nlist_choice='" + tc.choice + "'\ncustom_url='https://feeds.example.invalid/independent'\n"
					if tc.version != "" {
						data += "selector_version=" + tc.version + "\n"
					}
				} else {
					path = flat
					data = "SYSWARDEN_CUSTOM_HASH='" + strings.Repeat("a", 64) + "'\nSYSWARDEN_LIST_CHOICE='" + tc.choice + "'\nSYSWARDEN_CUSTOM_URL='https://feeds.example.invalid/independent'\n"
					if tc.version != "" {
						data += "SYSWARDEN_LIST_SELECTOR_VERSION=" + tc.version + "\n"
					}
				}
				write(path, data)
				err := CheckHistoricalNativeThreatList(context.Background(), root, flat)
				if (err != nil) != tc.invalid || errors.Is(err, ErrRetiredCriticalList) != tc.retired {
					t.Fatalf("unexpected admission: %v", err)
				}
				if tc.retired && !strings.Contains(err.Error(), "explicit replacement") {
					t.Fatal(err)
				}
				got, err := readSecureFileByPathBounded(path, maximumUserModuleSize)
				if err != nil || !bytes.Equal(got, []byte(data)) {
					t.Fatalf("selector input changed: %v", err)
				}
			})
		}
	}
}

func TestHistoricalNativeThreatListRejectsAmbiguousOrArchivedSource(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "modules")
	flat := filepath.Join(root, "syswarden-auto.conf")
	if err := os.WriteFile(flat+".bak", []byte("SYSWARDEN_LIST_CHOICE=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckHistoricalNativeThreatList(context.Background(), root, flat); err == nil {
		t.Fatal("admitted backup-only source")
	}
	if err := os.Mkdir(modules, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modules, "10-network.toml"), []byte("[network.blocklists]\nlist_choice='2'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err := CheckHistoricalNativeThreatList(context.Background(), root, flat)
	if err == nil || !strings.Contains(err.Error(), "ambiguous unversioned") {
		t.Fatalf("unproven selector accepted: %v", err)
	}
}

func TestHistoricalNativeThreatListUsesHistoricalMissingChoice(t *testing.T) {
	root := t.TempDir()
	flat := filepath.Join(root, "syswarden-auto.conf")
	if err := os.WriteFile(flat, []byte("SYSWARDEN_LIST_CHOICE=2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "modules"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := CheckHistoricalNativeThreatList(context.Background(), root, flat); err != nil {
		t.Fatalf("historical empty modules directory selects the modular no-list default: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.toml"), []byte("schema_version=1\n[core]\ninstall_profile='standard-v1'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckHistoricalNativeThreatList(context.Background(), root, flat); err == nil || !strings.Contains(err.Error(), "candidate standard profile selects Standard") {
		t.Fatalf("admitted different implicit choices: %v", err)
	}

}

func TestHistoricalNativeThreatListRejectsIncompleteCustomReplacement(t *testing.T) {
	root := t.TempDir()
	flat := filepath.Join(root, "syswarden-auto.conf")
	for _, raw := range []string{"SYSWARDEN_LIST_SELECTOR_VERSION=2\nSYSWARDEN_LIST_CHOICE=2\n", "SYSWARDEN_LIST_CHOICE=3\nSYSWARDEN_CUSTOM_URL=https://feeds.example.invalid/independent\n"} {
		if err := os.WriteFile(flat, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := CheckHistoricalNativeThreatList(context.Background(), root, flat); err == nil {
			t.Fatal("admitted an incomplete Custom source")
		}
	}
	modules := filepath.Join(root, "modules")
	if err := os.Mkdir(modules, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modules, "10-network.toml"), []byte("[network.blocklists]\nselector_version=2\nlist_choice='2'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckHistoricalNativeThreatList(context.Background(), root, flat); err == nil {
		t.Fatal("admitted a modular Custom selection without a source")
	}

}

func TestHistoricalNativeThreatListRejectsLinkedSource(t *testing.T) {
	for _, format := range []string{"modular", "flat"} {
		t.Run(format, func(t *testing.T) {
			root := t.TempDir()
			flat := filepath.Join(root, "syswarden-auto.conf")
			path, data := flat, "SYSWARDEN_LIST_CHOICE=4\n"
			if format == "modular" {
				modules := filepath.Join(root, "modules")
				if err := os.Mkdir(modules, 0700); err != nil {
					t.Fatal(err)
				}
				path, data = filepath.Join(modules, "10-network.toml"), "[network.blocklists]\nlist_choice='4'\n"
			}
			original := filepath.Join(root, "independent")
			if err := os.WriteFile(original, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(original, path); err != nil {
				t.Fatal(err)
			}
			if err := CheckHistoricalNativeThreatList(context.Background(), root, flat); err == nil {
				t.Fatal("admitted a symbolic link as the selector")
			}
		})
	}
}

func TestHistoricalNativeThreatListAdmitsReadOnlyOperatorSelection(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "modules")
	if err := os.Mkdir(modules, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(modules, "10-network.toml")
	if err := os.WriteFile(path, []byte("[network.blocklists]\nlist_choice='4'\n"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := CheckHistoricalNativeThreatList(context.Background(), root, filepath.Join(root, "syswarden-auto.conf")); err != nil {
		t.Fatalf("refused a safe read-only selector: %v", err)
	}
}

func TestHistoricalNativeThreatListRejectsInvalidDormantCustomSource(t *testing.T) {
	for _, choice := range []string{"1", "4"} {
		t.Run(choice, func(t *testing.T) {
			root := t.TempDir()
			flat := filepath.Join(root, "syswarden-auto.conf")
			if err := os.WriteFile(flat, []byte("SYSWARDEN_LIST_CHOICE="+choice+"\nSYSWARDEN_CUSTOM_URL=https://feeds.example.invalid/independent\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := CheckHistoricalNativeThreatList(context.Background(), root, flat); err == nil || !strings.Contains(err.Error(), "matching pairs") {
				t.Fatalf("invalid dormant flat feed: %v", err)
			}
			modules := filepath.Join(root, "modules")
			if err := os.Mkdir(modules, 0700); err != nil {
				t.Fatal(err)
			}
			raw := "[network.blocklists]\nlist_choice='" + choice + "'\ncustom_url='https://feeds.example.invalid/independent'\n"
			if err := os.WriteFile(filepath.Join(modules, "10-network.toml"), []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if err := CheckHistoricalNativeThreatList(context.Background(), root, flat); err == nil || !strings.Contains(err.Error(), "matching pairs") {
				t.Fatalf("invalid dormant modular feed: %v", err)
			}
		})
	}
}
