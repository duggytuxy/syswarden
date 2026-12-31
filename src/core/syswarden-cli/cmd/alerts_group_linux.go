package cmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
)

// Only exact, validated keys can group receipts. A display abbreviation,
// missing field or unknown report cannot stand in for a common value.
func (item terminalAlert) groupable() bool {
	return item.knownReport() &&
		item.ip != "unavailable" && item.ip == terminalAlertIP(item.ip) && item.historyContext() != "unavailable"
}

func (item terminalAlert) sameGroup(other terminalAlert) bool {
	return item.source == other.source && item.code == other.code && item.ip == other.ip && item.contextKey == other.contextKey
}

// The incoming receipt already occupies the last slot. Only count a
// previous receipt still retained and delivered after the watch began.
func (v *alertReview) repeated(item terminalAlert) bool {
	if v.waitBoth {
		// The first new pair may arrive in either source order. A
		// service or report-kind filter always excludes one side.
		return v.allowsOverlap() && v.previousSourceRow(v.table.GetRowCount()-1, item, v.repeatFrom) != 0
	}
	if !item.groupable() {
		return false
	}
	for i := v.retained - 2; i >= 0; i-- {
		prior := v.history[(v.oldest+i)%alertReviewLimit]
		if prior.number < v.repeatFrom {
			break
		}
		if item.sameGroup(prior) {
			return true
		}
	}
	return false
}

// Use the paused, filtered table as the only source of navigation targets.
// A new pending receipt may change the count, never the chosen member.
type receiptGroup struct {
	rows             []int
	cursor, pending  int
	earliest, latest time.Time
	kind             int
}

func (v *alertReview) selectedGroup() receiptGroup {
	if !v.paused || v.marker == nil {
		return receiptGroup{}
	}
	selected, _ := v.table.GetSelection()
	anchor, ok := v.marker.GetReference().(terminalAlert)
	if !ok || !anchor.groupable() || anchor.number != v.selected || !v.matches(anchor) ||
		selected < 1 || selected >= v.table.GetRowCount() || v.table.GetCell(selected, 0) != v.marker {
		return receiptGroup{}
	}
	cursor := v.groupRow
	if cursor == 0 {
		cursor = selected
	}
	g := receiptGroup{kind: anchor.reportKind(), cursor: -1, earliest: anchor.received.UTC(), latest: anchor.received.UTC()}
	for i := 1; i < v.table.GetRowCount(); i++ {
		r, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || !v.matches(r) {
			return receiptGroup{}
		}
		if !anchor.sameGroup(r) {
			continue
		}
		if i == cursor {
			g.cursor = len(g.rows)
		}
		g.rows = append(g.rows, i)
		at := r.received.UTC()
		if at.Before(g.earliest) {
			g.earliest = at
		}
		if at.After(g.latest) {
			g.latest = at
		}
	}
	if g.cursor < 0 {
		return receiptGroup{}
	}
	for i := range v.count {
		if anchor.sameGroup(v.pending[(v.first+i)%alertReviewLimit]) {
			g.pending++
		}
	}
	return g
}

func (v *alertReview) groupKey(event *tcell.EventKey) bool {
	key := event.Key()
	switch key {
	case tcell.KeyLeft, tcell.KeyRight, tcell.KeyHome, tcell.KeyEnd, tcell.KeyEnter:
	case tcell.KeyRune:
		if event.Rune() != 'F' {
			return false
		}
	default:
		return false
	}
	g := v.selectedGroup()
	if len(g.rows) == 0 {
		return true
	}
	switch key {
	case tcell.KeyLeft:
		g.cursor = max(0, g.cursor-1)
	case tcell.KeyRight:
		g.cursor = min(len(g.rows)-1, g.cursor+1)
	case tcell.KeyHome:
		g.cursor = 0
	case tcell.KeyEnd:
		g.cursor = len(g.rows) - 1
	case tcell.KeyEnter:
		v.focusRow(g.rows[g.cursor])
		v.showDetail(0, false)
		return true
	case tcell.KeyRune:
		// Commit the highlighted receipt even if the table already has
		// these filters. Do not revive a previously hidden selection.
		row := g.rows[g.cursor]
		item, ok := v.table.GetCell(row, 0).GetReference().(terminalAlert)
		if !ok || !item.groupable() {
			return true
		}
		v.hiddenSelection = 0
		v.showAddress, v.showAddressTimes, v.showBanReview = false, false, false
		v.focusRow(row)
		v.setFilterKind(v.filter, item.ip, item.contextKey, g.kind+1)
		v.pages.SwitchToPage("feed")
		return true
	}
	v.groupRow = g.rows[g.cursor]
	return true
}

func (v *alertReview) renderGroup() {
	g := v.selectedGroup()
	if len(g.rows) == 0 {
		v.health.SetText("Receipt group | G/Esc Back\n\nSelect a known report with an IP and exact context.\nUse x to inspect other report kinds.")
		return
	}
	var text strings.Builder
	fmt.Fprintf(&text, "Receipt group | %s | G/Esc Back\n", reportKinds[g.kind].label)
	fmt.Fprintf(&text, "Same IP and context | Retained %d | Pending %d\n", len(g.rows), g.pending)
	fmt.Fprintf(&text, "Earliest UTC %s\nLatest UTC   %s\n", addressTimestamp(g.earliest), addressTimestamp(g.latest))
	fmt.Fprintf(&text, "Receipt %d/%d | Left/Right Move   Enter Inspect\n", g.cursor+1, len(g.rows))
	text.WriteString("F Filter group and stay paused   c Clear on feed\n")
	text.WriteString("  Filtered row   Received UTC          Session row\n")
	const limit = 5
	first := max(0, min(g.cursor-limit/2, len(g.rows)-limit))
	for _, row := range g.rows[first:min(len(g.rows), first+limit)] {
		r, ok := v.table.GetCell(row, 0).GetReference().(terminalAlert)
		if !ok {
			v.health.SetText("Receipt group unavailable. Press Esc to return.")
			return
		}
		mark := " "
		if row == g.rows[g.cursor] {
			mark = ">"
		}
		fmt.Fprintf(&text, "%s %12d   %s   %d\n", mark, row, addressTimestamp(r.received), r.number)
	}
	if v.evicted != 0 || v.missed != 0 {
		text.WriteString("Session gaps. Lost receipts cannot be grouped.\n")
	}
	text.WriteString("Retained times only. No shared cause or block verified.")
	v.health.SetText(text.String())
}
