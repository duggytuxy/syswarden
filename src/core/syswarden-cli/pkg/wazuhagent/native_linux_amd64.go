//go:build linux && amd64

package wazuhagent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"time"

	"golang.org/x/sys/unix"
)

// Repeat the fixed file checks even after authorization. The native lock
// cannot prevent restoration of an independent service or its configuration.
func (probe hostProbe) checkAgentServices(ctx context.Context, root string, owner int) error {
	if err := probe.checkAgentManager(ctx); err != nil {
		return err
	}
	if err := checkAgentUnits(root, owner); err != nil {
		return err
	}
	if !probe.trusted("/var", unix.S_IFDIR) {
		return errAgentServiceState
	}
	var st unix.Stat_t
	for _, path := range []string{
		"/var/ossec",
		"/etc/init.d/ossec", "/etc/init.d/wazuh-agent", "/etc/rc.d/init.d/wazuh-agent",
		"/etc/default/wazuh-agent", "/etc/sysconfig/wazuh-agent", "/etc/wazuh-manager",
		"/usr/share/doc/wazuh-agent", "/usr/share/lintian/overrides/wazuh-agent",
	} {
		if !errors.Is(probe.lstat(path, &st), unix.ENOENT) {
			return errAgentServiceState
		}
	}
	return ctx.Err()
}

type accountLookup struct {
	account func(string) (*user.User, error)
	group   func(string) (*user.Group, error)
}

func systemAccounts() accountLookup {
	return accountLookup{account: user.Lookup, group: user.LookupGroup}
}

// Package exclusion does not serialize account administration. Require
// explicit absence for both names and trusted, unchanged local databases
// across the lookups and the final policy check. Never read shadow data or
// copy identity values into the installation plan or recovery records.
func (probe hostProbe) verifyAgentAccounts(ctx context.Context, lookup accountLookup, confirm func() bool) bool {
	if ctx.Err() != nil {
		return false
	}
	passwd, ok := probe.trustedIdentity("/etc/passwd", unix.S_IFREG)
	if !ok {
		return false
	}
	groups, ok := probe.trustedIdentity("/etc/group", unix.S_IFREG)
	if !ok {
		return false
	}
	const name = "wazuh"
	account, userErr := lookup.account(name)
	var u user.UnknownUserError
	if account != nil || !errors.As(userErr, &u) || string(u) != name || ctx.Err() != nil {
		return false
	}
	group, groupErr := lookup.group(name)
	var g user.UnknownGroupError
	if group != nil || !errors.As(groupErr, &g) || string(g) != name || ctx.Err() != nil {
		return false
	}
	return (confirm == nil || confirm()) && probe.unchangedFile("/etc/group", groups) &&
		probe.unchangedFile("/etc/passwd", passwd) && ctx.Err() == nil
}

// Vendor scripts can reuse an existing account or replace an old service
// definition even on first install. Neither case is part of this grant.
func checkPristine(ctx context.Context, family string) error {
	probe := hostProbe{lstat: unix.Lstat, run: (*exec.Cmd).Run}
	if err := probe.checkAgentServices(ctx, "/", 0); err != nil {
		return err
	}
	if !probe.verifyAgentAccounts(ctx, systemAccounts(), nil) {
		return errors.New("cannot establish absence of Wazuh service accounts")
	}
	if family == "deb" {
		items, err := os.ReadDir("/var/lib/dpkg/updates")
		if err != nil || len(items) > 0 {
			return errors.New("resolve pending dpkg updates before Wazuh installation")
		}
	}
	return nil
}

// The native manager acquires its own database locks. Never invoke a solver,
// refresh metadata, pass enrollment variables, or relax signature policy.
func nativeCommand(ctx context.Context, family string, file *os.File, dryRun bool) (*exec.Cmd, error) {
	if !sealed(file) {
		return nil, errors.New("native installation requires sealed input")
	}
	const input = "/proc/self/fd/3"
	var cmd *exec.Cmd
	switch family {
	case "deb":
		if dryRun {
			cmd = exec.CommandContext(ctx, "/usr/bin/dpkg", "--no-act", "--install", input)
		} else {
			cmd = exec.CommandContext(ctx, "/usr/bin/dpkg", "--skip-same-version", "--refuse-downgrade", "--install", input)
		}
	case "rpm":
		if dryRun {
			cmd = exec.CommandContext(ctx, "/usr/bin/rpm", "--define", "_pkgverify_level all", "--test", "--install", input)
		} else {
			cmd = exec.CommandContext(ctx, "/usr/bin/rpm", "--define", "_pkgverify_level all", "--install", input)
		}
	default:
		return nil, errors.New("Wazuh package format is not supported")
	}
	cmd.ExtraFiles = []*os.File{file}
	cmd.Dir = "/"
	cmd.Env = nativeEnvironment()
	return cmd, nil
}

func nativeEnvironment() []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "LANG=C", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
}

// Keep the dry-run executable identity private to a single installation.
// A later application consumes that observation even when handoff fails.
type nativeManager struct {
	probe    hostProbe
	dispatch func(context.Context, review, *os.File, func() error) error
	tested   struct {
		tool    fileIdentity
		path    string
		plan    review
		archive *os.File
	}
}

func (m *nativeManager) run(ctx context.Context, plan review, file *os.File, dryRun bool, confirm func() error) error {
	tested := m.tested
	m.tested.archive = nil
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !dryRun {
		if confirm == nil || file == nil || tested.archive != file || tested.plan != plan || !m.probe.unchangedFile(tested.path, tested.tool) {
			return errGuard
		}
		return m.dispatch(ctx, plan, file, func() error {
			if err := confirm(); err != nil {
				return err
			}
			if !m.probe.unchangedFile(tested.path, tested.tool) {
				return errGuard
			}
			return ctx.Err()
		})
	}
	limited, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd, err := nativeCommand(limited, plan.Family, file, true)
	if err != nil {
		return err
	}
	tool, ok := m.probe.trustedIdentity(cmd.Path, unix.S_IFREG)
	if !ok {
		return errors.New("native package tool is not trusted")
	}
	if err := m.probe.run(cmd); err != nil || limited.Err() != nil || !m.probe.unchangedFile(cmd.Path, tool) {
		return errors.New("native Wazuh transaction check failed, review package prerequisites and signing trust")
	}
	m.tested.path, m.tested.tool, m.tested.plan, m.tested.archive = cmd.Path, tool, plan, file
	return nil
}
