package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
	"golang.org/x/sys/unix"
)

// The packaged CLI supplies a fresh anonymous pipe on fd 3 for this one
// dashboard run. Private historical readers never enter this path.
func dashboardAlertsPipe(fd int) *os.File {
	if fd < 3 || os.Getenv("SYSWARDEN_TUI_NAVIGATION") != "alerts-v1" ||
		os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return nil
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PIPEFS_MAGIC {
		return nil
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_WRONLY {
		return nil
	}
	unix.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "dashboard-navigation")
}

func dashboardAlertTitle(node string) string {
	if node == "local" {
		return " [white::b]SYSwarden[-:-:-] | a Local alerts | " + SysWardenVersion + " "
	}
	return " [white::b]SYSwarden " + SysWardenVersion + "[-:-:-] "
}

var dashboardAlertSources = [...]struct{ key, description string }{
	{"ALL", "Kernel observations and WAF reports"},
	{"KERNEL", "Kernel observations only"},
	{"WAF", "WAF reports and decoding errors"},
}

// These are display choices only. The CLI independently resolves the
// exact message against its closed parser codes before starting readers.
var dashboardWAFKinds = [...]struct{ code, label string }{
	{"", "All WAF reports"},
	{"DETECTED", "WAF detection"},
	{"BANNED", "WAF ban report"},
	{"SIMULATED-BAN", "WAF simulation"},
	{"SHADOW-ALERT", "WAF shadow alert"},
	{"ALLOWED", "WAF allowance"},
	{"COMPLIANCE-OK", "Compliance OK"},
	{"COMPLIANCE-DRIFT", "Compliance drift"},
	{"JSON ERROR", "WAF JSON error"},
}

type dashboardAlerts struct {
	open, confirmed bool
	source, kind    int
	pauseNext       bool
}

// Global exit shortcuts also discard any pending dashboard handoff.
func (d *dashboardAlerts) quit(event *tcell.EventKey) bool {
	if event.Rune() != 'q' && event.Rune() != 'Q' && event.Key() != tcell.KeyCtrlC {
		return false
	}
	*d = dashboardAlerts{}
	return true
}

func (d dashboardAlerts) panel() *tview.TextView {
	var text strings.Builder
	text.WriteString("\n  SYSwarden | Local alerts | READ ONLY\n\n")
	text.WriteString("  Start a live feed on this host. No replay.\n")
	text.WriteString("  Choose the first filter. Both sources keep collecting.\n\n")
	for i, source := range dashboardAlertSources {
		mark := " "
		if d.source == i {
			mark = ">"
		}
		fmt.Fprintf(&text, "  %s %-9s %s\n", mark, source.key, source.description)
	}
	if d.source >= 0 && d.source < len(dashboardAlertSources) && dashboardAlertSources[d.source].key == "WAF" &&
		d.kind >= 0 && d.kind < len(dashboardWAFKinds) {
		kind := dashboardWAFKinds[d.kind]
		fmt.Fprintf(&text, "\n  Left/Right Report kind    %d of %d\n", d.kind+1, len(dashboardWAFKinds))
		fmt.Fprintf(&text, "  > %-22s %s\n", kind.label, kind.code)
	} else {
		text.WriteString("\n  Select WAF to choose a report kind with Left/Right.\n\n")
	}
	if d.pauseNext {
		text.WriteString("  P  Pause on first match       ON\n")
	} else {
		text.WriteString("  P  Pause on first match       OFF\n")
	}
	text.WriteString("  No snapshot rows or peer data enter the feed.\n")
	text.WriteString("  Silence cannot verify health or blocking.\n\n")
	text.WriteString("  In the feed\n")
	text.WriteString("  Enter Inspect   p Pause   f Source   / Choose kind\n")
	text.WriteString("  h Health   g Gaps   v Firewall   ? Help\n")
	text.WriteString("  Esc from the feed starts a fresh local dashboard.\n\n")
	text.WriteString("  Up/Down or f Choose   Enter Start   Esc Cancel   q Exit")
	panel := tview.NewTextView().SetText(text.String()).SetWrap(false)
	panel.SetBorder(true).SetBorderColor(tcell.ColorSteelBlue)
	return panel
}

// Consume every key in the picker. In particular no legacy registry
// shortcut may reach the table while a read-only choice is in progress.
func (d *dashboardAlerts) key(event *tcell.EventKey, local, focused bool) bool {
	if !d.open {
		if !local || !focused || event.Key() != tcell.KeyRune || event.Rune() != 'a' {
			return false
		}
		*d = dashboardAlerts{open: true}
		return true
	}
	if !local || event.Key() == tcell.KeyEscape {
		*d = dashboardAlerts{}
		return true
	}
	switch event.Key() {
	case tcell.KeyEnter:
		d.confirmed = true
	case tcell.KeyLeft:
		d.kind = max(0, d.kind-1)
	case tcell.KeyRight:
		d.kind = min(len(dashboardWAFKinds)-1, d.kind+1)
	case tcell.KeyUp:
		d.source = max(0, d.source-1)
	case tcell.KeyDown:
		d.source = min(len(dashboardAlertSources)-1, d.source+1)
	case tcell.KeyRune:
		switch event.Rune() {
		case 'f':
			d.source = (d.source + 1) % len(dashboardAlertSources)
		case 'P':
			d.pauseNext = !d.pauseNext
		}
	}
	if dashboardAlertSources[d.source].key != "WAF" {
		d.kind = 0
	}
	return true
}

func (d dashboardAlerts) finish(pipe *os.File, local bool) bool {
	if !d.confirmed {
		return true
	}
	if !d.open || pipe == nil || !local || d.source < 0 || d.source >= len(dashboardAlertSources) {
		return false
	}
	choice := dashboardAlertSources[d.source].key
	if d.kind != 0 {
		if choice != "WAF" || d.kind < 0 || d.kind >= len(dashboardWAFKinds) {
			return false
		}
		choice += "+" + dashboardWAFKinds[d.kind].code
	}
	if d.pauseNext {
		choice = "NEXT+" + choice
	}
	msg := "syswarden.alerts.v1 " + choice + "\n"
	n, err := pipe.WriteString(msg)
	return err == nil && n == len(msg)
}
