//go:build linux && amd64

package wazuhagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func configPathFixture(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root := fixtureRoot(t, dir)
	if err := root.MkdirAll("agent/etc", 0700); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("agent/etc/ossec.conf", []byte("synthetic configuration"), 0600); err != nil {
		t.Fatal(err)
	}
	return root, filepath.Join(dir, "agent")
}

func TestAgentConfigPathIdentity(t *testing.T) {
	root, path := configPathFixture(t)
	before, err := statAgentConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("agent/etc/independent", []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.Mkdir("agent/other", 0700); err != nil {
		t.Fatal(err)
	}
	if same, err := statAgentConfig(path); err != nil || same != before {
		t.Fatal("unrelated directory activity changed the configuration observation", err)
	}
	// Relocate the entire etc directory. The file and its immediate parent
	// retain their identities, but the outer directory is different.
	if err := root.Rename("agent", "original"); err != nil {
		t.Fatal(err)
	}
	if err := root.Mkdir("agent", 0700); err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("original/etc", "agent/etc"); err != nil {
		t.Fatal(err)
	}
	after, err := statAgentConfig(path)
	if err != nil || before.fileIdentity != after.fileIdentity || before.etc != after.etc || before.tree == after.tree {
		t.Fatal("replacement was indistinguishable from the original location", err)
	}
	if raw, err := root.ReadFile("agent/etc/independent"); err != nil || string(raw) != "preserve" {
		t.Fatal("lost unrelated configuration")
	}
	if raw, err := root.ReadFile("agent/etc/ossec.conf"); err != nil || string(raw) != "synthetic configuration" {
		t.Fatal("changed the original configuration")
	}

	for _, entry := range []string{"agent", "agent/etc", "agent/etc/ossec.conf"} {
		t.Run(entry, func(t *testing.T) {
			root, path := configPathFixture(t)
			if err := root.Rename(entry, entry+".original"); err != nil {
				t.Fatal(err)
			}
			if err := root.Symlink(filepath.Base(entry)+".original", entry); err != nil {
				t.Fatal(err)
			}
			if raw, err := root.ReadFile("agent/etc/ossec.conf"); err != nil || string(raw) != "synthetic configuration" {
				t.Fatal("linked positive control failed", err)
			}
			if got, err := statAgentConfig(path); !errors.Is(err, unix.ELOOP) || got != (configIdentity{}) {
				t.Fatal("linked configuration produced an observation", err)
			}
		})
	}
}

func TestAgentDirectoryContinuity(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		for _, stage := range []string{"registered", "postflight"} {
			for name, edit := range map[string]func(*configIdentity){
				"unchanged": func(*configIdentity) {},
				"tree":      func(c *configIdentity) { c.tree.inode++ },
				"tree mode": func(c *configIdentity) { c.tree.mode ^= 0001 },
				"device":    func(c *configIdentity) { c.etc.device++ },
				"directory": func(c *configIdentity) { c.etc.inode++ },
				"owner":     func(c *configIdentity) { c.etc.uid++ },
				"group":     func(c *configIdentity) { c.etc.gid++ },
				"mode":      func(c *configIdentity) { c.etc.mode ^= 0020 },
			} {
				t.Run(family+"/"+stage+"/"+name, func(t *testing.T) {
					f := newFirstInstall(t, family)
					token := f.token
					if stage == "registered" {
						f.host.Version, f.host.ConfigPresent, token = nativeVersion, true, ""
					}
					observations := 0
					f.engine.inspect = func(context.Context) (Host, error) {
						h := f.host
						if h.ConfigPresent {
							h.config = fixtureConfigIdentity(fixtureConfigFile())
							observations++
							if observations == 2 {
								edit(&h.config)
							}
						}
						return h, nil
					}
					text, err := f.attempt(t.Context(), token)
					if observations != 2 {
						t.Fatal("missing registered observation")
					}
					wantErr, confirmation := errStale, "already registered locally"
					if stage == "postflight" {
						wantErr, confirmation = errPending, " installed."
						if !slices.Equal(f.calls, []string{"check", "apply"}) {
							t.Fatal("wrong number of simulated package actions")
						}
						f.assertFiles(intentName, outcomeName)
					} else {
						if len(f.calls) != 0 {
							t.Fatal("changed an independent agent")
						}
						f.assertFiles()
					}
					if name == "unchanged" {
						if err != nil || !strings.Contains(text, confirmation) {
							t.Fatal("unchanged directory blocked confirmation", err)
						}
					} else if !errors.Is(err, wantErr) || strings.Contains(text, confirmation) {
						t.Fatal("confirmed a changed directory", err)
					}
				})
			}
		}
	}
}

func TestAgentRejectsUnsafeCapturedTree(t *testing.T) {
	for name, edit := range map[string]func(*configIdentity){
		"owner":            func(c *configIdentity) { c.tree.uid++ },
		"group write":      func(c *configIdentity) { c.tree.mode |= 0020 },
		"other write":      func(c *configIdentity) { c.tree.mode |= 0002 },
		"wrong type":       func(c *configIdentity) { c.tree.mode = unix.S_IFREG | 0600 },
		"linked directory": func(c *configIdentity) { c.etc.mode = unix.S_IFLNK | 0777 },
	} {
		t.Run(name, func(t *testing.T) {
			// The initial path check still sees the trusted directory.
			probe := fakeHostProbe(t, dpkgRow+debAgent, true)
			probe.configStat = func(string) (configIdentity, error) {
				c := fixtureConfigIdentity(fixtureConfigFile())
				edit(&c)
				return c, nil
			}
			if got, err := probe.inspect(t.Context(), debianOS); err == nil || got != (Host{}) {
				t.Fatal("unsafe captured directory produced a registration")
			}
		})
	}
}
