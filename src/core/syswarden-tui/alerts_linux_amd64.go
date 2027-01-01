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
var dashboardWAFKinds = [...]struct{ code, label, check string }{
	{"", "All WAF reports", "Press x to separate detections, bans and errors."},
	{"DETECTED", "WAF detection", "Check for a separate response to the detection."},
	{"BANNED", "WAF ban report", "Check the owner, current control and expiry."},
	{"SIMULATED-BAN", "WAF simulation", "Keep simulations separate from live ban reports."},
	{"SHADOW-ALERT", "WAF shadow alert", "Check the shadow policy before inferring action."},
	{"ALLOWED", "WAF allow report", "Check policy intent and any existing controls."},
	{"COMPLIANCE-OK", "Compliance OK", "Verify packet delivery separately."},
	{"COMPLIANCE-DRIFT", "Compliance drift", "Compare drift with the approved policy."},
	{"JSON ERROR", "WAF JSON error", "Press g to check gaps. Raw input stays hidden."},
}

var dashboardPairOrders = [...]struct{ choice, label string }{
	{"BOTH+ALL", "Either source first"},
	{"K2W+ALL", "Kernel then WAF"},
	{"W2K+ALL", "WAF then kernel"},
}

var dashboardBanTriggers = [...]string{"", "ALLOWED", "DETECTED"}

type dashboardAlerts struct {
	open, confirmed, reviewing bool
	source, kind               int
	pauseNext, pauseRepeat     bool
	openGroup, openFirewall    bool
	openOverlap, openBans      bool
	banTrigger                 int
	pairKind, pairOrder        int // Watch only. The feed still shows both sources.
}

func (d dashboardAlerts) allowsRepeat() bool {
	return d.kind >= 0 && d.kind < len(dashboardWAFKinds) && dashboardWAFKinds[d.kind].code != "JSON ERROR"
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
	// This picker uses only the closed local choices below. Keep the text
	// markers for monochrome terminals and never render source data here.
	text.WriteString("\n  [lightskyblue::b]SYSwarden | Local alerts | READ ONLY[-:-:-]\n\n")
	if d.reviewing {
		d.describeSelection(&text)
	} else {
		d.describeChoices(&text)
	}
	panel := tview.NewTextView().SetDynamicColors(true).SetText(text.String()).SetWrap(false)
	panel.SetBorder(true).SetBorderColor(tcell.ColorSteelBlue)
	return panel
}

func (d dashboardAlerts) describeSelection(text *strings.Builder) {
	source := dashboardAlertSources[d.source]
	text.WriteString("  [lightskyblue::b]Review selection | No collection yet[-:-:-]\n\n")
	fmt.Fprintf(text, "  Source       %s\n  %s\n", source.key, source.description)
	check := "Press x to compare reports from both sources."
	switch source.key {
	case "KERNEL":
		check = "Press v to inspect structure. Verify drops separately."
	case "WAF":
		kind := dashboardWAFKinds[d.kind]
		check = kind.check
		fmt.Fprintf(text, "  Report       %s\n", kind.label)
		if kind.code != "" {
			fmt.Fprintf(text, "  Exact code   %s\n", kind.code)
		}
	}
	fmt.Fprintf(text, "  %s\n", check)
	if d.openBans {
		if d.banTrigger == 0 {
			text.WriteString("\n  Pause at the first new WAF BANNED report.\n")
			text.WriteString("  Keep all other receipts in view for comparison.\n")
		} else {
			fmt.Fprintf(text, "\n  Wait for WAF BANNED then %s.\n", dashboardBanTriggers[d.banTrigger])
			text.WriteString("  Match the latest ban for that IP and its service.\n")
			text.WriteString("  Both reports must fit in the live window.\n")
		}
		text.WriteString("  This opens a local list. No evidence is exported.\n")
	} else if d.openOverlap {
		text.WriteString("\n  Pause for the same IP in both sources.\n")
		fmt.Fprintf(text, "  New receipts   [yellow::b]%s[-:-:-]\n", dashboardPairOrders[d.pairOrder].label)
		if d.pairKind != 0 {
			kind := dashboardWAFKinds[d.pairKind]
			fmt.Fprintf(text, "  WAF trigger    [yellow::b]%s  %s[-:-:-]\n", kind.label, kind.code)
			text.WriteString("  Other reports stay visible without triggering.\n")
		}
		text.WriteString("  The same IP cannot prove a common incident.\n")
	} else if d.pauseRepeat || d.openGroup {
		text.WriteString("\n  Pause on two new receipts retained together.\n")
		text.WriteString("  Both need the same kind, IP and exact context.\n")
		if d.openGroup {
			text.WriteString("  Open the group. Press F there to filter the feed.\n")
		}
	} else if d.openFirewall {
		text.WriteString("\n  Pause once and open the latest firewall check.\n")
		text.WriteString("  Compare its start with the local receipt time.\n")
		text.WriteString("  Esc returns to the matching row. No extra probe.\n")
	} else if d.pauseNext {
		text.WriteString("\n  Pause once on the first new match.\n")
	} else {
		text.WriteString("\n  Follow new matches. Press p to pause.\n")
	}
	text.WriteString("  Both sources keep collecting while paused.\n")
	text.WriteString("  No replay. A report cannot verify enforcement.\n\n")
	text.WriteString("  [lightskyblue::b]While paused in the viewer[-:-:-]\n")
	if d.openBans {
		text.WriteString("  Up/Down Move   [ ] Same IP   { } Same service\n")
		if d.banTrigger != 0 {
			text.WriteString("  t Inspect later receipt   Enter Review ban report\n")
		} else {
			text.WriteString("  Enter Review   Esc Back to feed\n")
		}
	} else if d.openOverlap {
		text.WriteString("  Left/Right Choose a receipt   Enter Inspect\n")
		text.WriteString("  Up/Down Earlier matches   Esc Back to feed\n")
	} else {
		text.WriteString("  Enter Inspect     g Check for losses     G Group\n")
		if d.openFirewall {
			text.WriteString("  N Preview next match   Enter Return to checks\n")
		} else {
			text.WriteString("  N Preview next pending match, then Enter to step\n")
		}
	}
	text.WriteString("  p Resume and show the latest match\n")
	text.WriteString("  ? or Esc Back to selection    q Exit")
}

func (d dashboardAlerts) describeChoices(text *strings.Builder) {
	text.WriteString("  Start a live feed on this host. No replay.\n")
	text.WriteString("  Choose the first filter. Both sources keep collecting.\n")
	for i, source := range dashboardAlertSources {
		mark := " "
		if d.source == i {
			mark = "[lightskyblue::b]>"
		}
		fmt.Fprintf(text, "  %s %-9s %s[-:-:-]\n", mark, source.key, source.description)
	}
	if d.openBans {
		fmt.Fprintf(text, "  Left/Right Pause trigger   %d of %d   Home/End First/last\n", d.banTrigger+1, len(dashboardBanTriggers))
		if d.banTrigger == 0 {
			text.WriteString("  > First new WAF ban report\n  Right to wait for a later report as well.\n")
		} else {
			fmt.Fprintf(text, "  > WAF BANNED then %s\n", dashboardBanTriggers[d.banTrigger])
			text.WriteString("  Same IP and service. Both sources stay visible.\n")
		}
	} else if d.openOverlap {
		kind := dashboardWAFKinds[d.pairKind]
		label := kind.label
		if d.pairKind == 0 {
			label = "Any known WAF action"
		}
		fmt.Fprintf(text, "  Left/Right WAF trigger   %d of %d   Home/End First/last\n", d.pairKind+1, len(dashboardWAFKinds)-1)
		fmt.Fprintf(text, "  [yellow::b]> %-22s %s[-:-:-]\n", label, kind.code)
		fmt.Fprintf(text, "  Tab  Receipt order    [yellow::b]%s[-:-:-]\n", dashboardPairOrders[d.pairOrder].label)
	} else if d.source >= 0 && d.source < len(dashboardAlertSources) && dashboardAlertSources[d.source].key == "WAF" &&
		d.kind >= 0 && d.kind < len(dashboardWAFKinds) {
		kind := dashboardWAFKinds[d.kind]
		fmt.Fprintf(text, "  Left/Right Report kind    %d of %d    Home/End First/last\n", d.kind+1, len(dashboardWAFKinds))
		fmt.Fprintf(text, "  > %-22s %s\n", kind.label, kind.code)
		var left, right string
		if d.kind > 0 {
			left = "Left   " + dashboardWAFKinds[d.kind-1].label
		}
		if d.kind+1 < len(dashboardWAFKinds) {
			right = "Right  " + dashboardWAFKinds[d.kind+1].label
		}
		fmt.Fprintf(text, "    %-26s %s\n", left, right)
	} else {
		text.WriteString("\n  Select WAF to choose a report kind with Left/Right.\n\n")
	}
	state := func(enabled bool) string {
		if enabled {
			return "[yellow::b]ON [-:-:-]"
		}
		return "OFF"
	}
	fmt.Fprintf(text, "  P  Pause on first match       %-3s   ? Review selection\n", state(d.pauseNext))
	fmt.Fprintf(text, "  V  Firewall on first match    %-3s   Pauses the feed\n", state(d.openFirewall))
	if !d.allowsRepeat() {
		text.WriteString("  R  Unavailable for decoding errors\n")
		text.WriteString("  W  Unavailable for decoding errors\n")
	} else {
		fmt.Fprintf(text, "  R  Pause on repeat            %-3s   Same IP and context\n", state(d.pauseRepeat))
		fmt.Fprintf(text, "  W  Open group on repeat       %-3s   Pauses the feed\n", state(d.openGroup))
	}
	if d.source == 0 {
		fmt.Fprintf(text, "  B  Same IP in both sources    %-3s   Opens comparison\n", state(d.openOverlap))
		if d.openBans && d.banTrigger != 0 {
			text.WriteString("  L  List on later WAF report   [yellow::b]ON[-:-:-]    Keeps all sources\n")
		} else {
			fmt.Fprintf(text, "  L  List on first WAF ban      %-3s   Keeps all sources\n", state(d.openBans))
		}
	} else {
		text.WriteString("  B  Select ALL to compare IPs across sources\n")
		text.WriteString("  In the feed   L List visible WAF ban reports\n")
	}
	text.WriteString("  Silence cannot verify health or blocking.\n")
	text.WriteString("  Enter Inspect   p Pause   f Source   / Choose kind\n")
	text.WriteString("  h Health   g Gaps   G Group   v Firewall   ? Help\n")
	text.WriteString("  Esc from the feed starts a fresh local dashboard.\n")
	text.WriteString("  [lightskyblue::b]Up/Down or f Choose   Enter Start   Esc Cancel   q Exit[-:-:-]")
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
	if local && d.reviewing {
		if event.Key() == tcell.KeyEscape || event.Key() == tcell.KeyRune && event.Rune() == '?' {
			d.reviewing = false
		}
		return true
	}
	if !local || event.Key() == tcell.KeyEscape {
		*d = dashboardAlerts{}
		return true
	}
	// A decoding error cannot supply a matching IP. Keep the watch
	// separate from the single-source filter when changing sources.
	kind, last := &d.kind, len(dashboardWAFKinds)-1
	if d.openOverlap {
		kind, last = &d.pairKind, last-1
	} else if d.openBans {
		kind, last = &d.banTrigger, len(dashboardBanTriggers)-1
	}
	switch event.Key() {
	case tcell.KeyEnter:
		d.confirmed = true
	case tcell.KeyTab:
		if d.openOverlap {
			d.pairOrder = (d.pairOrder + 1) % len(dashboardPairOrders)
		}
	case tcell.KeyLeft:
		*kind = max(0, *kind-1)
	case tcell.KeyRight:
		*kind = min(last, *kind+1)
	case tcell.KeyHome:
		*kind = 0
	case tcell.KeyEnd:
		*kind = last
	case tcell.KeyUp:
		d.source = max(0, d.source-1)
	case tcell.KeyDown:
		d.source = min(len(dashboardAlertSources)-1, d.source+1)
	case tcell.KeyRune:
		switch event.Rune() {
		case 'f':
			d.source = (d.source + 1) % len(dashboardAlertSources)
		case '?':
			d.reviewing = true
		case 'B', 'L':
			if d.source == 0 {
				d.openBans = event.Rune() == 'L' && !d.openBans
				d.openOverlap = event.Rune() == 'B' && !d.openOverlap
				d.pauseNext, d.openFirewall, d.pauseRepeat, d.openGroup = false, false, false, false
			}
		case 'P', 'V':
			d.openBans = false
			d.pauseRepeat, d.openGroup, d.openOverlap = false, false, false
			d.pauseNext = event.Rune() == 'P' && !d.pauseNext
			d.openFirewall = event.Rune() == 'V' && !d.openFirewall
		case 'R', 'W':
			if d.allowsRepeat() {
				d.openBans = false
				d.pauseNext, d.openFirewall, d.openOverlap = false, false, false
				d.pauseRepeat = event.Rune() == 'R' && !d.pauseRepeat
				d.openGroup = event.Rune() == 'W' && !d.openGroup
			}
		}
	}
	if dashboardAlertSources[d.source].key != "WAF" {
		d.kind = 0
	}
	if d.source != 0 {
		d.openOverlap, d.openBans = false, false
	}
	if !d.openBans {
		d.banTrigger = 0
	}
	if !d.openOverlap {
		d.pairKind, d.pairOrder = 0, 0
	}
	if !d.allowsRepeat() {
		d.pauseRepeat, d.openGroup = false, false
	}
	return true
}

func (d dashboardAlerts) finish(pipe *os.File, local bool) bool {
	if !d.confirmed {
		return true
	}
	if !d.open || d.reviewing || pipe == nil || !local || d.source < 0 || d.source >= len(dashboardAlertSources) ||
		(d.pairKind != 0 || d.pairOrder != 0) && !d.openOverlap || d.banTrigger != 0 && !d.openBans {
		return false
	}
	choice := dashboardAlertSources[d.source].key
	if d.kind != 0 {
		if choice != "WAF" || d.kind < 0 || d.kind >= len(dashboardWAFKinds) {
			return false
		}
		choice += "+" + dashboardWAFKinds[d.kind].code
	}
	if d.openBans {
		if choice != "ALL" || d.openOverlap || d.openFirewall || d.pauseNext || d.pauseRepeat || d.openGroup ||
			d.banTrigger < 0 || d.banTrigger >= len(dashboardBanTriggers) {
			return false
		}
		choice = "BANS+ALL"
		if d.banTrigger != 0 {
			choice += "+" + dashboardBanTriggers[d.banTrigger]
		}
	} else if d.openOverlap {
		if choice != "ALL" || d.openFirewall || d.pauseNext || d.pauseRepeat || d.openGroup ||
			d.pairOrder < 0 || d.pairOrder >= len(dashboardPairOrders) ||
			d.pairKind < 0 || d.pairKind >= len(dashboardWAFKinds) || dashboardWAFKinds[d.pairKind].code == "JSON ERROR" {
			return false
		}
		choice = dashboardPairOrders[d.pairOrder].choice
		if d.pairKind > 0 {
			choice += "+" + dashboardWAFKinds[d.pairKind].code
		}
	} else if d.openFirewall {
		if d.pauseNext || d.pauseRepeat || d.openGroup {
			return false
		}
		choice = "FIRE+" + choice
	} else if d.pauseRepeat || d.openGroup {
		if d.pauseNext || d.pauseRepeat && d.openGroup || !d.allowsRepeat() {
			return false
		}
		if d.openGroup {
			choice = "VIEW+" + choice
		} else {
			choice = "PAIR+" + choice
		}
	} else if d.pauseNext {
		choice = "NEXT+" + choice
	}
	msg := "syswarden.alerts.v1 " + choice + "\n"
	n, err := pipe.WriteString(msg)
	return err == nil && n == len(msg)
}
