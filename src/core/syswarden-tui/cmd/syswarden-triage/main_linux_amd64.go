// Command syswarden-triage renders one private historical fleet or integrity page.
// The trusted local launcher supplies a separate grant on descriptor 3.
package main

import (
	"os"
	"time"

	"syswarden-tui/pkg/investigation"
)

type viewer struct {
	page, trust *os.File
	now         func() time.Time
}

func main() {
	v := viewer{os.Stdin, os.NewFile(3, "grant"), time.Now}
	if !v.run(os.Args[1:], os.Stdout) {
		os.Exit(1)
	}
}

func (v viewer) run(args []string, out *os.File) bool {
	return investigation.RenderTriage(args, v.page, v.trust, out, v.now, false)
}
