//go:build linux && amd64

package wazuhagent

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAgentUnitDependencyInventory(t *testing.T) {
	for _, path := range []string{
		"etc/systemd/system/multi-user.target.wants/wazuh-agent.service",
		"etc/systemd/system/custom.target.requires/wazuh-agent.service",
		"run/systemd/system/monitor.service.upholds/wazuh-agent.service",
		"run/systemd/transient/wazuh-agent.service",
		"run/systemd/generator.early/local.target.wants/wazuh-agent.service",
		"run/systemd/generator/monitor.service.requires/wazuh-agent.service",
		"run/systemd/generator.late/wazuh-agent.service.d",
		"run/systemd/system.control/wazuh-agent.service.d",
		"etc/systemd/system.control/wazuh-agent.service.d",
		"etc/systemd/system/wazuh-.service.d",
		"etc/systemd/system.attached/wazuh-agent.service",
		"run/systemd/system.attached/wazuh-agent.service",
		"usr/lib/systemd/system/wazuh-agent.service.wants",
		"usr/local/lib/systemd/system/wazuh-agent.service.requires",
		"etc/systemd/system/wazuh-agent.service.upholds",
	} {
		t.Run(path, func(t *testing.T) {
			dir := t.TempDir()
			root := fixtureRoot(t, dir)
			if err := root.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			unrelated := filepath.Join(filepath.Dir(path), "other.service")
			if err := root.Symlink("../other.service", unrelated); err != nil {
				t.Fatal(err)
			}
			if err := checkAgentUnits(dir, os.Geteuid()); err != nil {
				t.Fatal("unrelated link blocked inspection", err)
			}
			if err := root.Symlink("../absent.service", path); err != nil {
				t.Fatal(err)
			}
			if err := checkAgentUnits(dir, os.Geteuid()); !errors.Is(err, errAgentServiceState) {
				t.Fatal("dangling service entry was ignored")
			}
			if other, err := root.Readlink(unrelated); err != nil || other != "../other.service" {
				t.Fatal("unrelated link changed")
			}
			if link, err := root.Readlink(path); err != nil || link != "../absent.service" {
				t.Fatal("existing service entry changed")
			}
		})
	}
}

func TestAgentUnitAmbiguousPaths(t *testing.T) {
	const dep = "etc/systemd/system/custom.target.requires"
	for _, entry := range []string{"etc", "etc/systemd", "etc/systemd/system", dep} {
		t.Run(entry, func(t *testing.T) {
			dir := t.TempDir()
			root := fixtureRoot(t, dir)
			if err := root.MkdirAll(dep, 0700); err != nil {
				t.Fatal(err)
			}
			if checkAgentUnits(dir, os.Geteuid()) != nil || checkAgentUnits(dir, -1) == nil {
				t.Fatal("owner control failed")
			}
			if err := root.Chmod(entry, 0720); err != nil {
				t.Fatal(err)
			}
			if checkAgentUnits(dir, os.Geteuid()) == nil {
				t.Fatal("writable directory accepted")
			}
			if err := root.Chmod(entry, 0700); err != nil {
				t.Fatal(err)
			}
			if err := root.Rename(entry, entry+".original"); err != nil {
				t.Fatal(err)
			}
			if err := root.Symlink(filepath.Base(entry)+".original", entry); err != nil {
				t.Fatal(err)
			}
			if checkAgentUnits(dir, os.Geteuid()) == nil {
				t.Fatal("linked directory accepted")
			}
		})
	}
}

func TestFirstInstallPreservesServiceDependencies(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		t.Run(family, func(t *testing.T) {
			f := newFirstInstall(t, family)
			dir := t.TempDir()
			root := fixtureRoot(t, dir)
			const path = "run/systemd/system/other.service.requires/wazuh-agent.service"
			if err := root.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			f.engine.pristine = func(string) error { return checkAgentUnits(dir, os.Geteuid()) }
			if text, err := f.attempt(t.Context(), ""); err != nil || !strings.Contains(text, f.token) {
				t.Fatal("clean preview refused", err)
			}
			f.preflight = func() error { return root.WriteFile(path, []byte("private policy"), 0600) }
			if _, err := f.attempt(t.Context(), f.token); !errors.Is(err, errAgentServiceState) {
				t.Fatal("new dependency after package test did not block installation", err)
			}
			if text, err := f.attempt(t.Context(), ""); !errors.Is(err, errAgentServiceState) || text != "" {
				t.Fatal("existing dependency received a preview", err)
			}
			if !slices.Equal(f.calls, []string{"check"}) {
				t.Fatal("dispatched or retried a native package action")
			}
			f.assertFiles()
			if data, err := root.ReadFile(path); err != nil || string(data) != "private policy" {
				t.Fatal("changed service policy")
			}
		})
	}
}
