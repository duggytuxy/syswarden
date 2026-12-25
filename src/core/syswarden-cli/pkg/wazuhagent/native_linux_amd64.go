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

// Vendor scripts can reuse an existing account or replace an old service
// definition even on first install. Neither case is part of this grant.
func checkPristine(ctx context.Context, family string) error {
	probe := hostProbe{lstat: unix.Lstat, run: (*exec.Cmd).Run}
	if err := probe.checkAgentServices(ctx, "/", 0); err != nil {
		return err
	}
	_, userErr := user.Lookup("wazuh")
	_, groupErr := user.LookupGroup("wazuh")
	var u user.UnknownUserError
	var g user.UnknownGroupError
	if !errors.As(userErr, &u) || !errors.As(groupErr, &g) {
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

func runNative(ctx context.Context, plan review, file *os.File, dryRun bool, confirm func() error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !dryRun {
		return transact(ctx, plan, file, confirm)
	}
	limited, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd, err := nativeCommand(limited, plan.Family, file, true)
	if err != nil {
		return err
	}
	if !(hostProbe{lstat: unix.Lstat}).trusted(cmd.Path, unix.S_IFREG) {
		return errors.New("native package tool is not trusted")
	}
	if err := cmd.Run(); err != nil {
		return errors.New("native Wazuh transaction check failed, review package prerequisites and signing trust")
	}
	return nil
}
