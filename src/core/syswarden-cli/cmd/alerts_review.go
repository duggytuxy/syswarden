package cmd

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const alertReviewLimit = 128

// Project before queueing. Only validated display fields survive the source
// callback. Neither the review window nor its detail view needs a raw record.
type terminalAlert struct {
	number                    uint64
	received, reported        time.Time
	source, code, ip, context string
	color                     tcell.Color
}

func terminalAlertIP(value string) string {
	if len(value) <= 45 {
		if addr, err := netip.ParseAddr(value); err == nil && addr.Zone() == "" {
			return addr.String()
		}
	}
	return "unavailable"
}

var (
	alertLabel        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	alertKernelTarget = regexp.MustCompile(`^(PORT: [0-9]{1,5}|PROTO: [A-Za-z0-9]{1,12})$`)
)

func kernelTerminalIP(line string) string {
	// The text parser accepts address prefixes. For display, require one
	// complete SRC field separated by ordinary kernel log delimiters.
	var value string
	found := false
	for field := range strings.FieldsFuncSeq(line, func(r rune) bool { return r == ' ' || r == '\t' }) {
		if src, ok := strings.CutPrefix(field, "SRC="); ok {
			if found {
				return "unavailable"
			}
			found, value = true, src
		}
	}
	return terminalAlertIP(value)
}

func kernelTerminalRow(line string, phase alertStreamPhase, now time.Time) (terminalAlert, bool) {
	row, ok := parseKernelAlertRow(line, phase, now)
	if !ok {
		return terminalAlert{}, false
	}
	label := strings.TrimPrefix(row.Module, "SYSWARDEN-")
	if !alertLabel.MatchString(label) {
		label = "unavailable"
	}
	if alertKernelTarget.MatchString(row.Target) {
		label += " " + row.Target
	}
	// The kernel parser's historical BLOCKED label is not an enforcement receipt.
	return terminalAlert{received: now, source: "KERNEL", code: "OBSERVATION",
		ip: kernelTerminalIP(line), context: strings.Clone(label), color: tcell.ColorGray}, true
}

func wafTerminalRow(line string, phase alertStreamPhase, now time.Time) (terminalAlert, bool) {
	item := terminalAlert{received: now, source: "WAF", ip: "unavailable", context: "unavailable"}
	row, err := parseWAFAlertRow(line, phase, now)
	if err != nil {
		item.code, item.color = "JSON ERROR", tcell.ColorRed
		return item, false
	}
	item.reported, item.ip = row.reportedAt, terminalAlertIP(row.Source)
	item.code, item.color = row.Action, row.ActionColor
	if row.reportedAction != row.Action {
		// Unknown and missing codes use a legacy fallback in text mode.
		item.code, item.color = "UNKNOWN", tcell.ColorGray
	}
	if alertLabel.MatchString(row.service) {
		item.context = strings.Clone(row.service)
	}
	return item, true
}

func alertTerminalStatus(source string, status alertSourceStatus) string {
	state := "LIVE CONNECTING"
	if status.TerminalError != "" {
		state = "ERROR"
	} else if status.Following {
		state = "LIVE FOLLOWING"
	}
	if status.Notice != "" {
		state += " | NOTICE"
	}
	last := "none"
	if !status.LastLiveEvent.IsZero() {
		last = status.LastLiveEvent.UTC().Format("15:04:05 UTC")
	}
	return source + " SOURCE: " + state + " | Last " + last
}

func (item terminalAlert) details() string {
	reported := "unavailable"
	if !item.reported.IsZero() {
		reported = item.reported.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("Session row %d | %s | READ ONLY\n\n"+
		"Received: %s\nReported event time: %s\n"+
		"Observation: %s\nSource IP: %s\nContext: %s\n\n"+
		"Severity and policy: unavailable\nEnforcement and current state: unverified",
		item.number, item.source, item.received.UTC().Format(time.RFC3339),
		reported, item.code, item.ip, item.context)
}

const alertReviewHelp = `Local alerts | Keyboard help

j / Down     Next row          k / Up       Previous row
Home / End   First / last      PgUp / PgDn  Move one page
Enter        Inspect row       Esc          Back
p            Pause or follow the newest row
?            Toggle help       Ctrl+C       Stop both followers

Review pauses the display. Collection and source status continue.
Pending counts retained arrivals. Missed counts pending overflow.
Evicted counts rows aged out of the display. Counts last this session.
Rows use local receipt order. There is no replay or history lookup.
An empty display does not establish source or host health.`

// Only the tview event loop touches the frozen table and pending ring.
type alertReview struct {
	table                 *tview.Table
	status, detail        *tview.TextView
	statusWidth           int
	pages                 *tview.Pages
	beforeHelp            string
	marker                *tview.TableCell
	paused                bool
	pending               [alertReviewLimit]terminalAlert
	first, count          int
	seen, evicted, missed uint64
}

func newAlertReview() *alertReview {
	v := &alertReview{
		table:  tview.NewTable().SetSelectable(true, false).SetFixed(1, 1),
		status: tview.NewTextView().SetWrap(false),
		detail: tview.NewTextView(),
	}
	for i, title := range []string{" ", "RCVD UTC", "SOURCE", "OBSERVATION", "SOURCE IP", "CONTEXT"} {
		v.table.SetCell(0, i, tview.NewTableCell(title).SetSelectable(false).SetTextColor(tcell.ColorGray))
	}
	v.table.SetSelectionChangedFunc(v.selectRow)
	v.status.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if width != v.statusWidth {
			v.statusWidth = width
			v.updateStatus()
		}
		return x, y, width, height
	})
	// Re-clamp the selected row when a smaller terminal hides it. Preserve
	// ordinary mouse scrolling between size changes.
	lastHeight := 0
	v.table.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if height != lastHeight && v.marker != nil {
			v.table.Select(v.table.GetSelection())
		}
		lastHeight = height
		return x, y, width, height
	})
	v.table.SetMouseCapture(func(action tview.MouseAction, event *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if action == tview.MouseLeftClick {
			if row, _ := v.table.CellAt(event.Position()); row < 1 {
				return action, nil
			}
		}
		return action, event
	})
	v.pages = tview.NewPages().
		AddPage("feed", v.table, true, true).
		AddPage("detail", v.detail, true, false).
		AddPage("help", tview.NewTextView().SetText(alertReviewHelp), true, false)
	v.updateStatus()
	return v
}

func (v *alertReview) updateStatus() {
	state := "FOLLOWING"
	if v.paused {
		state = "PAUSED"
	}
	rows := v.table.GetRowCount() - 1
	line := fmt.Sprintf("%s | Missed %d | Pending %d/%d | Rows %d/%d | Evicted %d",
		state, v.missed, v.count, alertReviewLimit, rows, alertReviewLimit, v.evicted)
	if v.statusWidth > 0 && len(line) > v.statusWidth {
		line = fmt.Sprintf("%s Missed %d Pending %d/%d", state, v.missed, v.count, alertReviewLimit)
		if totals := fmt.Sprintf(" Rows %d Evicted %d", rows, v.evicted); len(line)+len(totals) <= v.statusWidth {
			line += totals
		}
	}
	v.status.SetText(line)
}

func (v *alertReview) selectRow(row, _ int) {
	if row < 1 || row >= v.table.GetRowCount() {
		return
	}
	if v.marker != nil {
		v.marker.SetText(" ")
	}
	v.marker = v.table.GetCell(row, 0).SetText(">")
	if row != v.table.GetRowCount()-1 && !v.paused {
		v.paused = true
		v.updateStatus()
	}
}

func (v *alertReview) receive(item terminalAlert) {
	v.seen++
	item.number = v.seen
	if v.paused {
		v.pending[(v.first+v.count)%alertReviewLimit] = item
		if v.count == alertReviewLimit {
			v.first = (v.first + 1) % alertReviewLimit
			v.missed++
		} else {
			v.count++
		}
		v.updateStatus()
		return
	}
	v.appendRow(item)
	v.follow()
}

func (v *alertReview) appendRow(item terminalAlert) {
	if v.table.GetRowCount() > alertReviewLimit {
		v.table.RemoveRow(1)
		v.evicted++
	}
	n := v.table.GetRowCount()
	v.table.SetCell(n, 0, tview.NewTableCell(" ").SetReference(item))
	v.table.SetCellSimple(n, 1, item.received.UTC().Format("15:04:05"))
	v.table.SetCellSimple(n, 2, item.source)
	v.table.SetCell(n, 3, tview.NewTableCell(item.code).SetTextColor(item.color))
	v.table.SetCell(n, 4, tview.NewTableCell(item.ip).SetMaxWidth(18))
	v.table.SetCell(n, 5, tview.NewTableCell(item.context).SetExpansion(1))
}

func (v *alertReview) follow() {
	v.paused = false
	for v.count > 0 {
		v.appendRow(v.pending[v.first])
		v.pending[v.first] = terminalAlert{}
		v.first = (v.first + 1) % alertReviewLimit
		v.count--
	}
	if n := v.table.GetRowCount() - 1; n > 0 {
		v.table.Select(n, 0).ScrollToEnd()
	}
	v.updateStatus()
}

func (v *alertReview) key(event *tcell.EventKey) *tcell.EventKey {
	page, _ := v.pages.GetFrontPage()
	if event.Key() == tcell.KeyRune && event.Rune() == '?' {
		if page == "help" {
			v.pages.SwitchToPage(v.beforeHelp)
		} else {
			v.beforeHelp = page
			v.pages.SwitchToPage("help")
		}
		return nil
	}
	if event.Key() == tcell.KeyEscape {
		if page == "help" {
			v.pages.SwitchToPage(v.beforeHelp)
		} else {
			v.pages.SwitchToPage("feed")
		}
		return nil
	}
	if event.Key() == tcell.KeyRune && event.Rune() == 'p' {
		if v.paused {
			v.pages.SwitchToPage("feed")
			v.follow()
		} else {
			v.paused = true
			v.updateStatus()
		}
		return nil
	}
	if page == "feed" {
		if v.marker == nil {
			return nil
		}
		if event.Key() == tcell.KeyEnter {
			item, ok := v.marker.GetReference().(terminalAlert)
			if !ok {
				return nil
			}
			v.paused = true
			v.updateStatus()
			v.detail.SetText(item.details()).ScrollToBeginning()
			v.pages.SwitchToPage("detail")
			return nil
		}
	}
	return event
}
