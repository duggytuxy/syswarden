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

func TestAgentUnitAliasesDoNotExtendInstallAuthority(t *testing.T) {
	for _, item := range []struct{ root, target string }{
		{"etc/systemd/system", "/usr/lib/systemd/system/wazuh-agent.service"},
		{"run/systemd/system", "./wazuh-agent.service"},
		{"usr/lib/systemd/system", "wazuh-agent.service"},
		{"etc/systemd/system/custom.target.wants", "../wazuh-agent.service"},
		{"run/systemd/generator/other.service.requires", "../alternate/../wazuh-agent.service"},
		{"usr/local/lib/systemd/system/other.service.upholds", "/etc/systemd/system/wazuh-agent.service"},
	} {
		t.Run(item.root, func(t *testing.T) {
			dir := t.TempDir()
			root := fixtureRoot(t, dir)
			if err := root.MkdirAll(item.root, 0700); err != nil {
				t.Fatal(err)
			}
			for name, target := range map[string]string{
				"separate.service": "../another-wazuh-agent.service",
				"masked.service":   "/dev/null",
				"loop.service":     "loop.service",
			} {
				if err := root.Symlink(target, filepath.Join(item.root, name)); err != nil {
					t.Fatal(err)
				}
			}
			if err := checkAgentUnits(dir, os.Geteuid()); err != nil {
				t.Fatal("unrelated link blocked inspection", err)
			}
			alias := filepath.Join(item.root, "other.service")
			if err := root.Symlink(item.target, alias); err != nil {
				t.Fatal(err)
			}
			if err := checkAgentUnits(dir, os.Geteuid()); !errors.Is(err, errAgentServiceState) {
				t.Fatal("alias to the agent was ignored")
			}
			if got, err := root.Readlink(alias); err != nil || got != item.target {
				t.Fatal("alias was changed")
			}
		})
	}
}

func TestAgentAliasInventorySharesDependencyBudget(t *testing.T) {
	dir := t.TempDir()
	root := fixtureRoot(t, dir)
	if err := root.MkdirAll("units/custom.target.wants", 0700); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("../other.service", "units/custom.target.wants/other.service"); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	for budget := 0; budget <= 2; budget++ {
		remaining := budget
		if clearAgentPath(fd, "units", os.Geteuid(), &remaining) != (budget == 2) || remaining != 0 {
			t.Fatal("dependency entries escaped the shared bound", budget, remaining)
		}
	}
}

func TestFirstInstallBlocksNewServiceAlias(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		t.Run(family, func(t *testing.T) {
			f := newFirstInstall(t, family)
			dir := t.TempDir()
			root := fixtureRoot(t, dir)
			const alias = "etc/systemd/system/custom.target.wants/other.service"
			const target = "../wazuh-agent.service"
			if err := root.MkdirAll(filepath.Dir(alias), 0700); err != nil {
				t.Fatal(err)
			}
			f.engine.pristine = func(context.Context, string) error { return checkAgentUnits(dir, os.Geteuid()) }
			if text, err := f.attempt(t.Context(), ""); err != nil || !strings.Contains(text, f.token) {
				t.Fatal("clean preview refused", err)
			}
			f.preflight = func() error { return root.Symlink(target, alias) }
			if text, err := f.attempt(t.Context(), f.token); !errors.Is(err, errAgentServiceState) ||
				strings.Contains(text, alias) || strings.Contains(text, f.token) {
				t.Fatal("alias did not block dispatch", err)
			}
			if text, err := f.attempt(t.Context(), ""); !errors.Is(err, errAgentServiceState) || text != "" {
				t.Fatal("alias received an installation preview", err)
			}
			if !slices.Equal(f.calls, []string{"check"}) {
				t.Fatal("unexpected package action")
			}
			f.assertFiles()
			if got, err := root.Readlink(alias); err != nil || got != target {
				t.Fatal("existing alias was modified")
			}
		})
	}
}

func TestFirstInstallPostAuthorizationAliasPreservesRecovery(t *testing.T) {
	for _, family := range []string{"deb", "rpm"} {
		t.Run(family, func(t *testing.T) {
			f := newFirstInstall(t, family)
			dir := t.TempDir()
			root := fixtureRoot(t, dir)
			const alias = "run/systemd/system/other.service"
			if err := root.MkdirAll(filepath.Dir(alias), 0700); err != nil {
				t.Fatal(err)
			}
			f.engine.pristine = func(context.Context, string) error { return checkAgentUnits(dir, os.Geteuid()) }
			run := f.engine.run
			f.engine.run = func(ctx context.Context, plan review, file *os.File, check bool, confirm func() error) error {
				if check {
					return run(ctx, plan, file, check, confirm)
				}
				stage, err := f.engine.stage()
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = stage.Close() }()
				intent, err := openRecord(stage, intentName)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = intent.file.Close() }()
				probe := managerFixture(t, func() string { return managerReady })
				ready := func() bool {
					return dispatchInputsCurrent(ctx, probe, dir, os.Geteuid(), stage, intent, f.request, f.engine.stage)
				}
				if !ready() || confirm() != nil {
					t.Fatal("clean authorization refused")
				}
				if err := root.Symlink(agentUnit, alias); err != nil {
					t.Fatal(err)
				}
				if ready() || !dispatchStageCurrent(stage, intent, f.request, f.engine.stage) {
					t.Fatal("late alias did not stop an otherwise current dispatch")
				}
				return errGuard
			}
			if _, err := f.attempt(t.Context(), f.token); !errors.Is(err, errPending) || !errors.Is(err, errGuard) {
				t.Fatal("late refusal lost pending recovery", err)
			}
			f.assertFiles(intentName)
			if got, err := root.Readlink(alias); err != nil || got != agentUnit {
				t.Fatal("late alias was changed")
			}
			// Even after the fixture's independent administrator withdraws the
			// alias, the unresolved intent must still prevent a second attempt.
			if err := root.Remove(alias); err != nil {
				t.Fatal(err)
			}
			if _, err := f.attempt(t.Context(), f.token); !errors.Is(err, errPending) || !slices.Equal(f.calls, []string{"check"}) {
				t.Fatal("unresolved request was replayed", err)
			}
			f.assertFiles(intentName)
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
			if err := root.Chmod(entry, 0720); err != nil { // #nosec G302 -- [0720] Grant group write access to test rejection of a writable agent unit directory.
				t.Fatal(err)
			}
			if checkAgentUnits(dir, os.Geteuid()) == nil {
				t.Fatal("writable directory accepted")
			}
			if err := root.Chmod(entry, 0700); err != nil { // #nosec G302 -- [0700] Restore private traversal before testing a symlinked unit directory.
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
			f.engine.pristine = func(context.Context, string) error { return checkAgentUnits(dir, os.Geteuid()) }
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
