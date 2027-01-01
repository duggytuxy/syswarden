package cmd

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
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
	contextKey                string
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

// A legacy parser fallback or partial field cannot group unrelated receipts.
// Keep a protocol when present even if the table shows just the port.
func kernelContextKey(line, label string) string {
	var module, port, protocol string
	for field := range strings.FieldsFuncSeq(line, func(r rune) bool { return r == ' ' || r == '\t' }) {
		switch {
		case strings.HasPrefix(field, "[SYSWARDEN-") || strings.HasPrefix(field, "[CATCH-ALL"):
			if module != "" || len(field) > len("[SYSWARDEN-]")+32 || kernelModulePattern.FindString(field) != field {
				return ""
			}
			module = field
		case strings.HasPrefix(field, "DPT="):
			value := field[len("DPT="):]
			if len(value) > 5 || port != "" {
				return ""
			}
			if _, err := strconv.ParseUint(value, 10, 16); err != nil {
				return ""
			}
			port = "PORT: " + value
		case strings.HasPrefix(field, "PROTO="):
			value := field[len("PROTO="):]
			if protocol != "" || len(value) > 12 || !alertKernelTarget.MatchString("PROTO: "+value) {
				return ""
			}
			protocol = "PROTO: " + value
		}
	}
	if module == "" || port == "" && protocol == "" {
		return ""
	}
	name := strings.TrimSuffix(strings.TrimPrefix(module, "[SYSWARDEN-"), "]")
	if module == "[CATCH-ALL]" {
		name = "CATCH"
	}
	if !alertLabel.MatchString(name) || label != name+" "+cmp.Or(port, protocol) {
		return ""
	}
	if module == "[CATCH-ALL]" {
		// The display abbreviates this marker to CATCH, which is also
		// a valid module name. Preserve the distinction when filtering.
		label = "CATCH ALL " + cmp.Or(port, protocol)
	}
	if port != "" && protocol != "" {
		label += " " + protocol
	}
	return "KERNEL " + label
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
	return terminalAlert{received: now, source: "KERNEL", code: row.Action,
		ip: row.Source, context: strings.Clone(label), contextKey: kernelContextKey(line, label), color: tcell.ColorGray}, true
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
	if alertLabel.MatchString(row.service) && row.service != "unavailable" {
		item.context = strings.Clone(row.service)
		item.contextKey = "WAF " + item.context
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
	kind := reportKinds[item.reportKind()]
	return fmt.Sprintf("Session row %d | %s | READ ONLY\n"+
		"Received: %s\nReported event time: %s\n"+
		"%s | Code %s\nSource IP: %s\nContext: %s\nFilter key: %s\n"+
		"%s\nSeverity and policy: unavailable\nEnforcement and current state: unverified",
		item.number, item.source, item.received.UTC().Format(time.RFC3339),
		reported, kind.label, item.code, item.ip, item.context, cmp.Or(item.contextKey, "unavailable"), kind.meaning)
}

const alertReviewHelp = `Local alerts | Keyboard help   ? Toggle help   Ctrl+C Exit
j/Down Next   k/Up Previous   Enter Inspect   Esc Back
Home/End First/last row       PgUp/PgDn Move one page
p Pause/resume P Next V Firewall on next N Preview pending
R Wait for repeat  W Open group on repeat  F Filter group
f Filter feed  G Group by kind  B Same IP, both sources
i Selected IP (+IP)  s Service or kernel context (+CTX)
r Toggle report kind   / Choose a kind   c Clear filters
b WAF bans  L Ban list  b/n Prev/next detail  a IP history
[ ] Same IP   { } Same IP and context   < > WAF bans
t Times   r Ban review   ( ) Same service in ban review
u/U Allowed  d/D Detected  Shift for previous in service
h Health   v Firewall   m Ages   g Gaps   o Source totals
x Reports  [ ] Pick  Left/Right Receipt  B [ ] WAF watch

Review pauses the display. Collection and source status continue.
Rows show matches / retained. Counts cover both sources this session.
Pending (P) counts buffered arrivals. Missed (M) counts overflow.
Evicted (E) counts rows aged out of the window.
Rows use local receipt order. There is no replay or history lookup.
An empty display does not establish source or host health.`

// The event loop owns one receipt window and a separate pending ring.
// The table displays only matching rows from that window.
type alertReview struct {
	dashboard                     bool
	kind                          int // One-based closed report kind, zero for all kinds.
	kindChoice                    int
	banRow, banLead               int
	afterBan                      banWatch
	bans                          *tview.TextView
	waitBan                       bool
	choices                       *tview.TextView
	hiddenSelection               uint64
	table                         *tview.Table
	status, detail                *tview.TextView
	health                        *tview.TextView
	lastKernel, lastWAF           time.Time
	statusWidth                   int
	pages                         *tview.Pages
	beforeHelp                    string
	step                          *tview.TextView
	beforeStep                    string
	stepTarget, stepMissed        uint64
	beforeHealth                  string
	showGaps, showStats, showAges bool
	showReports, showChecks       bool
	showGroup                     bool
	showOverlap, pickEarlier      bool
	waitBoth                      bool
	pairWAF                       string // Optional WAF code for the watch and its resulting comparison.
	pairOrder, pairOffset         int
	pairFrom                      uint64 // First eligible receipt in the paused comparison.
	repeatFrom                    uint64
	openOnRepeat, openOnNext      bool
	groupRow                      int
	reportRows                    [len(reportKinds)]int
	reportPick, reportOffset      int
	showAddress, showAddressTimes bool
	showBanReview                 bool
	ageRows                       [6]int // Last retained table row at each age on the most recent draw.
	agePick                       int    // One-based band. Zero keeps the original selection.
	marker                        *tview.TableCell
	selected                      uint64
	filter, address               string
	contextKey                    string
	history                       [alertReviewLimit]terminalAlert
	oldest, retained              int
	paused, pauseNext             bool
	pending                       [alertReviewLimit]terminalAlert
	first, count                  int
	seen, evicted, missed         uint64
	evictedBy, missedBy           alertSourceCounts
}

// Keep only cumulative counts for displaced rows. Their addresses and
// contexts are no longer available for filtering.
type alertSourceCounts struct{ kernel, waf uint64 }

func (counts *alertSourceCounts) add(source string) {
	switch source {
	case "KERNEL":
		counts.kernel++
	case "WAF":
		counts.waf++
	}
}

func newAlertReview() *alertReview {
	v := &alertReview{
		table:   tview.NewTable().SetSelectable(true, false).SetFixed(1, 1),
		status:  tview.NewTextView().SetWrap(false),
		detail:  tview.NewTextView(),
		health:  tview.NewTextView().SetWrap(false),
		bans:    tview.NewTextView().SetWrap(false),
		choices: tview.NewTextView().SetWrap(false),
		step:    tview.NewTextView().SetWrap(false),
	}
	// Keep a text marker for monochrome terminals. A common focus style
	// avoids inverting each observation color into a different background.
	v.table.SetSelectedStyle(tcell.StyleDefault.Foreground(tcell.ColorWhite).Background(tcell.ColorMidnightBlue).Bold(true))
	v.resetTable()
	v.table.SetSelectionChangedFunc(v.selectRow)
	v.status.SetDrawFunc(func(_ tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if width != v.statusWidth {
			v.statusWidth = width
			v.updateStatus()
			if v.showBanReview && v.marker != nil {
				row, _ := v.table.GetSelection()
				if selected, ok := v.marker.GetReference().(terminalAlert); ok {
					v.detail.SetText(v.addressHistory(row, selected))
				}
			}
		}
		return x, y, width, height
	})
	// Re-clamp the selected row when a smaller terminal hides it. Preserve
	// ordinary mouse scrolling between size changes.
	lastHeight := 0
	v.table.SetDrawFunc(func(screen tcell.Screen, x, y, width, height int) (int, int, int, int) {
		if v.table.GetRowCount() == 1 && height > 1 {
			message := "No receipts yet. Check both source states above."
			if v.filter != "" || v.address != "" || v.contextKey != "" || v.kind != 0 {
				message = "No matching rows. Press c to clear filters."
			}
			tview.Print(screen, message,
				x, y+1, width, tview.AlignLeft, tcell.ColorYellow)
		}
		if height != lastHeight && v.marker != nil {
			v.table.Select(v.table.GetSelection())
		}
		lastHeight = height
		return x, y, width, height
	})
	v.table.SetMouseCapture(func(action tview.MouseAction, event *tcell.EventMouse) (tview.MouseAction, *tcell.EventMouse) {
		if action == tview.MouseLeftClick {
			if row, _ := v.table.CellAt(event.Position()); row < 1 || row >= v.table.GetRowCount() {
				return action, nil
			}
		}
		return action, event
	})
	v.pages = tview.NewPages().
		AddPage("feed", v.table, true, true).
		AddPage("bans", v.bans, true, false).
		AddPage("kinds", v.choices, true, false).
		AddPage("step", v.step, true, false).
		AddPage("detail", v.detail, true, false).
		AddPage("health", v.health, true, false).
		AddPage("help", tview.NewTextView().SetText(alertReviewHelp), true, false)
	v.updateStatus()
	return v
}

func (v *alertReview) resetTable() {
	v.marker = nil
	v.table.Clear().SetOffset(0, 0)
	for i, title := range []string{" ", "RCVD UTC", "SOURCE", "OBSERVATION", "SOURCE IP", "CONTEXT"} {
		v.table.SetCell(0, i, tview.NewTableCell(title).SetSelectable(false).SetTextColor(tcell.ColorLightSkyBlue).SetAttributes(tcell.AttrBold))
	}
}

func (item terminalAlert) reportedBan() bool {
	return item.source == "WAF" && item.code == "BANNED"
}

func (v *alertReview) matches(item terminalAlert) bool {
	return v.matchesScope(item) && (v.kind == 0 || item.reportKind()+1 == v.kind)
}

func (v *alertReview) matchesScope(item terminalAlert) bool {
	source := v.filter == "" || item.source == v.filter
	if v.filter == "WAF BANS" {
		source = item.reportedBan()
	}
	return source && (v.address == "" || item.ip == v.address) &&
		(v.contextKey == "" || item.contextKey == v.contextKey)
}

func (v *alertReview) setFilter(source, address, contextKey string) {
	v.setFilterKind(source, address, contextKey, v.kind)
}

func (v *alertReview) setFilterKind(source, address, contextKey string, kind int) {
	if v.filter == source && v.address == address && v.contextKey == contextKey && v.kind == kind {
		return
	}
	v.clearPicks()
	// The one-shot pause belongs to this exact set of filters.
	v.cancelWatch()
	v.filter, v.address, v.contextKey, v.kind = source, address, contextKey, kind
	// Keep one session number while a filter hides a paused receipt.
	// An explicit move, inspection or resume replaces that preference.
	preferred := cmp.Or(v.hiddenSelection, v.selected)
	v.resetTable()
	selected, restored := 0, 0
	for i := range v.retained {
		item := v.history[(v.oldest+i)%alertReviewLimit]
		if v.matches(item) {
			v.showRow(item)
			if v.paused && item.number == v.selected {
				selected = v.table.GetRowCount() - 1
			}
			if v.paused && item.number == preferred {
				restored = v.table.GetRowCount() - 1
			}
		}
	}
	v.focusRow(cmp.Or(restored, selected))
	v.hiddenSelection = 0
	if v.paused && restored == 0 {
		v.hiddenSelection = preferred
	}
}

func (v *alertReview) updateStatus() {
	state := "FOLLOWING"
	if v.paused {
		state = "PAUSED"
	} else if v.afterBan.code != "" {
		state = "WAIT " + v.afterBan.code
	} else if v.waitBan {
		state = "WAIT BAN"
	} else if v.openOnNext {
		state = "WAIT CHECK"
	} else if v.pauseNext {
		state = "PAUSE NEXT"
	} else if v.openOnRepeat {
		state = "WAIT GROUP"
	} else if v.waitBoth {
		state = "WAIT BOTH"
	} else if v.repeatFrom != 0 {
		state = "WAIT REPEAT"
	}
	source := v.filter
	if source == "" {
		source = "ALL"
	}
	if v.kind > 0 {
		source += "+" + reportKinds[v.kind-1].code
	}
	if v.address != "" {
		source += "+IP"
	}
	if v.contextKey != "" {
		source += "+CTX"
	}
	rows := v.table.GetRowCount() - 1
	line := fmt.Sprintf("%s Filter %s Rows %d/%d Missed %d Pending %d/%d Evicted %d",
		state, source, rows, v.retained, v.missed, v.count, alertReviewLimit, v.evicted)
	if v.statusWidth > 0 && len(line) > v.statusWidth {
		totals := fmt.Sprintf("%d/%d", rows, v.retained)
		if v.filter == "" && v.address == "" && v.contextKey == "" && v.kind == 0 {
			totals = fmt.Sprintf("Rows %d", rows)
		}
		line = fmt.Sprintf("%s %s %s Missed %d Pending %d/%d Evicted %d",
			state, source, totals, v.missed, v.count, alertReviewLimit, v.evicted)
		if len(line) > v.statusWidth {
			line = fmt.Sprintf("%s %s %d/%d M:%d P:%d E:%d",
				state, source, rows, v.retained, v.missed, v.count, v.evicted)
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
	cell := v.table.GetCell(row, 0)
	item, ok := cell.GetReference().(terminalAlert)
	if !ok {
		return
	}
	v.marker = cell.SetText(">")
	if item.number != v.selected {
		v.hiddenSelection = 0
	}
	v.selected = item.number
	if row != v.table.GetRowCount()-1 && !v.paused {
		v.pause()
		v.updateStatus()
	}
}

func (v *alertReview) cancelWatch() {
	v.afterBan = banWatch{}
	v.pauseNext, v.openOnNext, v.waitBan = false, false, false
	v.repeatFrom, v.openOnRepeat, v.waitBoth = 0, false, false
	v.pairWAF, v.pairOrder, v.pairFrom, v.pairOffset = "", 0, 0, 0
}

func (v *alertReview) pause() {
	v.paused = true
	v.cancelWatch()
}

func (v *alertReview) receive(item terminalAlert) {
	v.seen++
	item.number = v.seen
	if v.paused {
		slot := (v.first + v.count) % alertReviewLimit
		if v.count == alertReviewLimit {
			v.missedBy.add(v.pending[slot].source)
			v.first = (v.first + 1) % alertReviewLimit
			v.missed++
			// The first gap changes the warning even when the operator
			// never moves. Keep an open help or health page in front.
			if v.missed == 1 && v.evicted == 0 && v.showAddress && v.marker != nil {
				row, _ := v.table.GetSelection()
				if selected, ok := v.marker.GetReference().(terminalAlert); ok {
					v.detail.SetText(v.addressHistory(row, selected))
				}
			}
		} else {
			v.count++
		}
		v.pending[slot] = item
		v.updateStatus()
		return
	}
	v.appendRow(item)
	// Stop on the first new match in delivery order. Later items in
	// this same draw batch must already enter the pending ring.
	lead := v.priorBan(item)
	if v.matches(item) && (lead != 0 || v.waitBan && item.reportedBan() || v.pauseNext || v.repeatFrom != 0 && v.repeated(item)) {
		bans, group, firewall, overlap, code := v.waitBan, v.openOnRepeat, v.openOnNext, v.waitBoth, v.pairWAF
		order, from := v.pairOrder, v.repeatFrom
		v.pause()
		v.focusRow(0)
		if page, _ := v.pages.GetFrontPage(); page == "feed" || page == "help" && v.beforeHelp == "feed" {
			if bans || lead != 0 {
				v.openBans(page)
				v.banRow, v.banLead = lead, lead
			} else if overlap {
				v.inspect(page, 'B')
				// Keep the exact match when a different WAF kind arrived later.
				v.pairWAF, v.pairOrder, v.pairFrom = code, order, from
			} else if group {
				v.inspect(page, 'G')
			} else if firewall {
				v.inspect(page, 'v')
			}
		}
		return
	}
	v.follow()
}

func (v *alertReview) appendRow(item terminalAlert) {
	if v.retained == alertReviewLimit {
		v.evictedBy.add(v.history[v.oldest].source)
		if v.matches(v.history[v.oldest]) {
			v.table.RemoveRow(1)
		}
		v.oldest = (v.oldest + 1) % alertReviewLimit
		v.evicted++
	} else {
		v.retained++
	}
	v.history[(v.oldest+v.retained-1)%alertReviewLimit] = item
	if v.matches(item) {
		v.showRow(item)
	}
}

func (v *alertReview) showRow(item terminalAlert) {
	n := v.table.GetRowCount()
	v.table.SetCell(n, 0, tview.NewTableCell(" ").SetReference(item))
	v.table.SetCellSimple(n, 1, item.received.UTC().Format("15:04:05"))
	v.table.SetCellSimple(n, 2, item.source)
	v.table.SetCell(n, 3, tview.NewTableCell(reportKinds[item.reportKind()].label).SetTextColor(item.color))
	v.table.SetCell(n, 4, tview.NewTableCell(item.ip).SetMaxWidth(18))
	v.table.SetCell(n, 5, tview.NewTableCell(item.context).SetExpansion(1))
}

func (v *alertReview) follow() {
	v.hiddenSelection = 0
	v.paused = false
	v.showAddress, v.showAddressTimes, v.showBanReview = false, false, false
	v.advancePending(v.count)
}

func (v *alertReview) advancePending(n int) {
	v.clearPicks()
	for range n {
		v.appendRow(v.pending[v.first])
		v.pending[v.first] = terminalAlert{}
		v.first = (v.first + 1) % alertReviewLimit
		v.count--
	}
	v.focusRow(0)
}

// Preserve a paused session row across changes in its visible table index.
// If the selection is hidden, use the newest match. Never select a header.
func (v *alertReview) focusRow(selected int) {
	if selected > 0 {
		v.table.Select(selected, 0)
	} else if n := v.table.GetRowCount() - 1; n > 0 {
		v.table.Select(n, 0).ScrollToEnd()
	} else {
		v.marker = nil
		v.selected = 0
		v.table.SetOffset(0, 0)
	}
	v.updateStatus()
}

// Only navigate the frozen, filtered table. Pending arrivals stay separate
// until the operator advances the window or resumes following.
func (v *alertReview) showDetail(step int, address bool) {
	if v.marker == nil {
		return
	}
	row, _ := v.table.GetSelection()
	n := v.table.GetRowCount() - 1
	if row < 1 || row > n || v.table.GetCell(row, 0) != v.marker || row+step < 1 || row+step > n {
		return
	}
	target := row + step
	item, ok := v.table.GetCell(target, 0).GetReference().(terminalAlert)
	if !ok || !v.matches(item) {
		return
	}
	v.pause()
	v.hiddenSelection = 0
	v.table.Select(target, 0)
	v.updateStatus()
	// Commit the requested view only after finding a valid target. A
	// step past either end must leave the visible history operable.
	v.showAddress = address
	var text string
	if v.showAddress {
		text = v.addressHistory(target, item)
		v.showAddress = text != ""
	}
	if !v.showAddress {
		v.showAddressTimes, v.showBanReview = false, false
		text = fmt.Sprintf("Filtered row %d of %d | b Previous  n Next  Esc Back\n%s", target, n, item.details()+v.addressSummary(target, item))
	}
	v.detail.SetText(text).ScrollToBeginning()
	v.pages.SwitchToPage("detail")
}

// A watch may open a review behind help. A kind chooser keeps its focus
// and the paused feed, since a new filter can hide the triggering row.
func (v *alertReview) inspect(page string, key rune) {
	v.clearPicks()
	gaps, stats, ages := key == 'g', key == 'o', key == 'm'
	reports, checks, group, overlap := key == 'x', key == 'v', key == 'G', key == 'B'
	if page == "health" && v.showGaps == gaps && v.showStats == stats && v.showAges == ages &&
		v.showReports == reports && v.showChecks == checks && v.showGroup == group && v.showOverlap == overlap {
		v.pages.SwitchToPage(v.beforeHealth)
		return
	}
	v.pause()
	v.showGaps, v.showStats, v.showAges = gaps, stats, ages
	v.showReports, v.showChecks, v.showGroup = reports, checks, group
	v.showOverlap, v.pickEarlier = overlap, false
	v.updateStatus()
	v.health.ScrollToBeginning()
	if page == "help" {
		v.beforeHealth, v.beforeHelp = v.beforeHelp, "health"
		return
	}
	if page != "health" {
		v.beforeHealth = page
	}
	v.pages.SwitchToPage("health")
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
	if page == "bans" && !(event.Key() == tcell.KeyRune && event.Rune() == 'p') {
		v.banKey(event)
		return nil
	}
	if page == "step" {
		v.stepKey(event)
		return nil
	}
	if (page == "feed" || page == "detail" || page == "health" && v.showChecks) && event.Key() == tcell.KeyRune && event.Rune() == 'N' {
		if v.paused {
			v.beforeStep = page
			v.previewStep()
			v.pages.SwitchToPage("step")
		}
		return nil
	}
	if page == "kinds" {
		v.chooseKind(event)
		return nil
	}
	if event.Key() == tcell.KeyEscape {
		if page == "detail" && v.showAddress {
			v.showDetail(0, false)
		} else if page == "help" {
			v.pages.SwitchToPage(v.beforeHelp)
		} else if page == "health" {
			v.pages.SwitchToPage(v.beforeHealth)
		} else {
			v.pages.SwitchToPage("feed")
		}
		return nil
	}
	if page != "help" && event.Key() == tcell.KeyRune && strings.ContainsRune("hgomxvG", event.Rune()) {
		v.inspect(page, event.Rune())
		return nil
	}
	if page == "health" && v.showGroup && v.groupKey(event) {
		return nil
	}
	if page == "health" && v.showOverlap && v.overlapKey(event) {
		return nil
	}
	if page == "health" && (v.showAges || v.showReports) && v.paused {
		pick, rows := &v.agePick, v.ageRows[:]
		if v.showReports {
			pick, rows = &v.reportPick, v.reportRows[:]
			switch event.Key() {
			case tcell.KeyLeft, tcell.KeyRight, tcell.KeyHome, tcell.KeyEnd:
				v.moveReport(event.Key())
				return nil
			}
		}
		if event.Key() == tcell.KeyRune && (event.Rune() == '[' || event.Rune() == ']') {
			if next := pickReceipt(rows, *pick, event.Rune() == ']'); next != *pick {
				*pick, v.reportOffset = next, 0
			}
			return nil
		}
		if event.Key() == tcell.KeyEnter {
			if *pick > 0 {
				row := rows[*pick-1]
				if v.showReports {
					row, _ = v.reportTarget()
				}
				if row > 0 && row < v.table.GetRowCount() {
					v.focusRow(row)
					v.showDetail(0, false)
				}
			}
			return nil
		}
	}
	if event.Key() == tcell.KeyRune && event.Rune() == 'p' {
		if v.paused {
			v.cancelWatch()
			v.pages.SwitchToPage("feed")
			v.follow()
		} else {
			v.pause()
			v.updateStatus()
		}
		return nil
	}
	if page == "detail" && event.Key() == tcell.KeyRune {
		switch event.Rune() {
		case 'L':
			if v.showBanReview {
				v.openBans(page)
				return nil
			}
		case 'a':
			v.showDetail(0, !v.showAddress)
			return nil
		case 't':
			if v.showAddress {
				v.showBanReview = false
				v.showAddressTimes = !v.showAddressTimes
				v.showDetail(0, true)
			}
			return nil
		case 'r':
			if v.showAddress {
				v.showBanReview = !v.showBanReview
				v.showDetail(0, true)
			}
			return nil
		case '[', ']', '{', '}', '<', '>':
			v.stepAddress(event.Rune())
			return nil
		case '(', ')', 'u', 'U', 'd', 'D':
			if v.showBanReview {
				v.stepAddress(event.Rune())
				return nil
			}
		case 'b':
			v.showDetail(-1, false)
			return nil
		case 'n':
			v.showDetail(1, false)
			return nil
		}
	}
	if page == "feed" {
		if v.waitBoth && event.Key() == tcell.KeyTab {
			v.pairOrder = (v.pairOrder + 1) % len(pairOrders)
			v.repeatFrom = v.seen + 1
			return nil
		}
		if event.Key() == tcell.KeyRune {
			switch event.Rune() {
			case '[', ']':
				if v.waitBoth {
					v.changePairKind(event.Rune() == ']')
					return nil
				}
			case 'L':
				v.openBans(page)
				return nil
			case 'A', 'D':
				if !v.paused && v.allowsOverlap() {
					code := "ALLOWED"
					if event.Rune() == 'D' {
						code = "DETECTED"
					}
					active := v.afterBan.code == code
					v.cancelWatch()
					if !active {
						v.afterBan = banWatch{code: code, first: v.seen + 1}
					}
					v.updateStatus()
				}
				return nil
			case 'P', 'V':
				if !v.paused {
					open := event.Rune() == 'V'
					active := v.pauseNext && v.openOnNext == open
					v.cancelWatch()
					if !active {
						v.pauseNext, v.openOnNext = true, open
					}
					v.updateStatus()
				}
				return nil
			case 'R', 'W', 'B':
				open, both := event.Rune() == 'W', event.Rune() == 'B'
				if both && v.paused {
					v.inspect(page, 'B')
				} else if !v.paused && (!both || v.allowsOverlap()) && (v.kind == 0 || reportKinds[v.kind-1].code != "JSON ERROR") {
					active := v.repeatFrom != 0 && open == v.openOnRepeat && both == v.waitBoth
					v.cancelWatch()
					if !active {
						v.repeatFrom, v.openOnRepeat, v.waitBoth = v.seen+1, open, both
					}
					v.updateStatus()
				}
				return nil
			case '/':
				v.kindChoice = v.kind
				if !v.offersKind(v.kindChoice) {
					v.kindChoice = 0
				}
				v.pages.SwitchToPage("kinds")
				return nil
			case 'b':
				next := "WAF BANS"
				if v.filter == next {
					next = ""
				}
				v.setFilter(next, v.address, v.contextKey)
				return nil
			case 'f':
				switch v.filter {
				case "":
					v.setFilter("KERNEL", v.address, v.contextKey)
				case "KERNEL":
					v.setFilter("WAF", v.address, v.contextKey)
				default:
					v.setFilter("", v.address, v.contextKey)
				}
				return nil
			case 'i':
				if v.address != "" {
					v.setFilter(v.filter, "", v.contextKey)
				} else if v.marker != nil {
					item, ok := v.marker.GetReference().(terminalAlert)
					if ok && item.ip != "unavailable" && item.ip == terminalAlertIP(item.ip) {
						v.setFilter(v.filter, item.ip, v.contextKey)
					}
				}
				return nil
			case 's':
				if v.contextKey != "" {
					v.setFilter(v.filter, v.address, "")
				} else if v.marker != nil {
					if item, ok := v.marker.GetReference().(terminalAlert); ok && item.contextKey != "" {
						v.setFilter(v.filter, v.address, item.contextKey)
					}
				}
				return nil
			case 'r':
				if v.kind != 0 {
					v.setFilterKind(v.filter, v.address, v.contextKey, 0)
				} else if v.marker != nil {
					item, ok := v.marker.GetReference().(terminalAlert)
					if ok && item.reportKind() < len(reportKinds)-1 {
						v.setFilterKind(v.filter, v.address, v.contextKey, item.reportKind()+1)
					}
				}
				return nil
			case 'c':
				v.setFilterKind("", "", "", 0)
				return nil
			}
		}
		if v.marker == nil {
			return nil
		}
		if event.Key() == tcell.KeyEnter {
			v.showDetail(0, false)
			return nil
		}
	}
	return event
}

func (v *alertReview) clearPicks() {
	v.agePick, v.reportPick, v.reportOffset, v.groupRow = 0, 0, 0, 0
	clear(v.ageRows[:])
	clear(v.reportRows[:])
}

// Only retained rows have inspectable detail. Pending counts continue
// updating while the retained table and active filters remain frozen.
func pickReceipt(rows []int, picked int, forward bool) int {
	step, start := 1, picked
	if !forward {
		step = -1
		if start == 0 {
			start = len(rows) + 1
		}
	}
	for i := start + step; i > 0 && i <= len(rows); i += step {
		if rows[i-1] != 0 {
			return i
		}
	}
	return picked
}
