//go:build linux && amd64

package wazuhagent

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const unknownService = "unknown"

// Even when the cancellation callback has not run, an expired deadline
// must prevent both launching the query and accepting its result.
func serviceTimeLeft(ctx context.Context, reserve time.Duration) bool {
	deadline, bounded := ctx.Deadline()
	return ctx.Err() == nil && (!bounded || time.Until(deadline) > reserve)
}

// Leave room for the mandatory host query (10 seconds plus its wait
// delay), even if this optional query uses its entire 3+1 second budget.
func (i installer) observeService(ctx context.Context) string {
	if !serviceTimeLeft(ctx, 15*time.Second) {
		return unknownService
	}
	return i.service(ctx)
}

// Both queries use fixed selectors, a trusted system tool and bounded
// private output. A diagnostic or incomplete read never establishes absence.
func (p hostProbe) unitQuery(ctx context.Context, action string) (string, bool) {
	const path = "/usr/bin/systemctl"
	if ctx == nil || !serviceTimeLeft(ctx, 0) {
		return "", false
	}
	tool, ok := p.trustedIdentity(path, unix.S_IFREG)
	if !ok {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch action {
	case "list-units":
		cmd = exec.CommandContext(ctx, path, "--system", "--no-pager", "--no-ask-password",
			"--all", "--plain", "--full", "--no-legend", "list-units", "basic.target", agentUnit)
	case "show":
		cmd = exec.CommandContext(ctx, path, "--system", "--no-pager", "--no-ask-password",
			"--all", "show", "--property=Id,LoadState,ActiveState,SubState,NeedDaemonReload,ControlPID,MainPID", agentUnit)
	default:
		return "", false
	}
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "LC_ALL=C", "LANG=C", "PATH=/usr/bin"}
	cmd.WaitDelay = time.Second
	stdout, stderr := &queryOutput{limit: 512}, &queryOutput{}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if !serviceTimeLeft(ctx, 0) || p.run(cmd) != nil || !p.unchangedFile(path, tool) ||
		!serviceTimeLeft(ctx, 0) || stdout.overflow || stderr.overflow {
		return "", false
	}
	return stdout.data.String(), true
}

// A loaded unit can survive removal of its backing files. List only units
// already known to the manager. Require a positive control on the same
// query so that empty output cannot authorize a first installation.
func (p hostProbe) checkAgentManager(ctx context.Context) error {
	raw, ok := p.unitQuery(ctx, "list-units")
	if !ok || !strings.HasSuffix(raw, "\n") || strings.Count(raw, "\n") != 1 ||
		strings.Contains(raw, agentUnit) || strings.ContainsAny(raw, "\x00\r\x1b") {
		return errAgentServiceState
	}
	fields := strings.Fields(raw)
	if len(fields) < 4 || fields[0] != "basic.target" || fields[1] != "loaded" || fields[2] != "active" || fields[3] != "active" {
		return errAgentServiceState
	}
	return nil
}

// Inspect only the named system unit. Keep this transient observation out
// of recovery records and never use it to start or retry a package action.
func (p hostProbe) serviceState(ctx context.Context) string {
	raw, ok := p.unitQuery(ctx, "show")
	if !ok || !strings.HasSuffix(raw, "\n") || strings.Count(raw, "\n") != 7 {
		return unknownService
	}
	values := make(map[string]string, 7)
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || value == "" || values[key] != "" {
			return unknownService
		}
		values[key] = value
	}
	if values["Id"] != agentUnit || values["LoadState"] != "loaded" ||
		values["NeedDaemonReload"] != "no" || values["ControlPID"] != "0" {
		return unknownService
	}
	// Withhold ambiguous observations during service changes. Keep process
	// identifiers private and never use this sample to control a process.
	pid, err := strconv.ParseUint(values["MainPID"], 10, 22)
	if err != nil || strconv.FormatUint(pid, 10) != values["MainPID"] ||
		(values["SubState"] == "running" && pid <= 1) || (values["SubState"] != "running" && pid != 0) {
		return unknownService
	}
	// Report only reviewed, internally consistent pairs. In particular,
	// active/exited is a distinct observation from active/running.
	switch values["ActiveState"] {
	case "active":
		switch values["SubState"] {
		case "running":
			return "active/running"
		case "exited":
			return "active/exited"
		}
	case "inactive":
		if values["SubState"] == "dead" {
			return "inactive/dead"
		}
	case "failed":
		if values["SubState"] == "failed" {
			return "failed/failed"
		}
	}
	return unknownService
}
