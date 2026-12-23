//go:build linux && amd64

package wazuhagent

import (
	"context"
	"os/exec"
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

// Inspect only the named system unit. Keep this transient observation out
// of recovery records and never use it to start or retry a package action.
func (p hostProbe) serviceState(ctx context.Context) string {
	const path = "/usr/bin/systemctl"
	if !serviceTimeLeft(ctx, 0) || !p.trusted(path, unix.S_IFREG) {
		return unknownService
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--system", "--no-pager", "--no-ask-password", "show",
		"--property=Id,LoadState,ActiveState,SubState", "wazuh-agent.service")
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "LC_ALL=C", "LANG=C", "PATH=/usr/bin"}
	cmd.WaitDelay = time.Second
	stdout, stderr := &queryOutput{limit: 512}, &queryOutput{}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if !serviceTimeLeft(ctx, 0) || p.run(cmd) != nil || !serviceTimeLeft(ctx, 0) || stdout.overflow || stderr.overflow {
		return unknownService
	}
	raw := stdout.data.String()
	if !strings.HasSuffix(raw, "\n") || strings.Count(raw, "\n") != 4 {
		return unknownService
	}
	values := make(map[string]string, 4)
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || value == "" || values[key] != "" {
			return unknownService
		}
		values[key] = value
	}
	if values["Id"] != "wazuh-agent.service" || values["LoadState"] != "loaded" {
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
