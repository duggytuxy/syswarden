package main

import (
	"os"
	"time"

	"syswarden-tui/pkg/investigation"
)

// The launcher selects the page on stdin and a separate grant on FD 3.
// Neither a path supplied on the command line nor a regular file can select
// the historical view. Keep the existing no-argument dashboard independent.
func reviewTriage(args []string, page, grant, output *os.File, clock func() time.Time) bool {
	if len(args) < 2 || args[0] != "--v5-triage" ||
		os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return false
	}
	return investigation.RenderTriage(args[1:], page, grant, output, clock, true)
}
