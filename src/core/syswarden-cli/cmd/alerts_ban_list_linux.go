package cmd

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
)

type banWatch struct {
	code  string
	first uint64
}

func afterBanChoice(choice string) string {
	switch choice {
	case dashboardBanList + "+ALLOWED":
		return "ALLOWED"
	case dashboardBanList + "+DETECTED":
		return "DETECTED"
	}
	return ""
}

// Ban review splits an address history at every visible ban. Do not look
// through a newer ban for the same address, even on a different service.
func (v *alertReview) priorBan(item terminalAlert) int {
	w := v.afterBan
	if w.first == 0 || item.source != "WAF" || item.code != w.code || !item.groupable() || !v.allowsOverlap() || !v.matches(item) {
		return 0
	}
	for i := v.table.GetRowCount() - 2; i > 0; i-- {
		r, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || r.number < w.first {
			break
		}
		if r.reportedBan() && r.ip == item.ip {
			if r.contextKey == item.contextKey {
				return i
			}
			break
		}
	}
	return 0
}

type banListEntry struct {
	row  int
	item terminalAlert
}

// A list selection is a row of the frozen, filtered table. Pending
// arrivals cannot move it. Keep the feed selection until Enter.
func (v *alertReview) banRows() (rows []banListEntry, cursor int) {
	if !v.paused {
		return nil, 0
	}
	for i := 1; i < v.table.GetRowCount(); i++ {
		r, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || !v.matches(r) {
			return nil, 0
		}
		if r.reportedBan() {
			if i == v.banRow || v.banRow == 0 && r.number <= v.selected {
				cursor = len(rows)
			}
			rows = append(rows, banListEntry{i, r})
		}
	}
	if v.banRow != 0 && (len(rows) == 0 || rows[cursor].row != v.banRow) {
		return nil, 0
	}
	return rows, cursor
}

func (v *alertReview) openBans(page string) {
	v.pause()
	v.showAddress, v.showAddressTimes, v.showBanReview = false, false, false
	v.banRow, v.banLead = 0, 0
	v.updateStatus()
	v.bans.ScrollToBeginning()
	if page == "help" {
		v.beforeHelp = "bans"
		return
	}
	v.pages.SwitchToPage("bans")
}

func (v *alertReview) banKey(event *tcell.EventKey) {
	if event.Key() == tcell.KeyEscape || event.Key() == tcell.KeyRune && event.Rune() == 'L' {
		v.pages.SwitchToPage("feed")
		return
	}
	rows, pos := v.banRows()
	if len(rows) == 0 {
		return
	}
	switch event.Key() {
	case tcell.KeyHome:
		pos = 0
	case tcell.KeyEnd:
		pos = len(rows) - 1
	case tcell.KeyUp, tcell.KeyLeft:
		pos--
	case tcell.KeyDown, tcell.KeyRight:
		pos++
	case tcell.KeyPgUp:
		pos -= 5
	case tcell.KeyPgDn:
		pos += 5
	case tcell.KeyRune:
		key := event.Rune()
		if rows[pos].row == v.banLead && key == 't' {
			v.showBanReview = true
			v.showDetail(0, true)
			return
		}
		if !strings.ContainsRune("[]{}", key) {
			return
		}
		step := 1
		if key == '[' || key == '{' {
			step = -1
		}
		anchor := rows[pos].item
		for j := pos + step; j >= 0 && j < len(rows); j += step {
			r := rows[j].item
			sameIP := anchor.ip != "unavailable" && terminalAlertIP(anchor.ip) == anchor.ip && anchor.ip == r.ip
			sameService := anchor.historyContext() != "unavailable" && anchor.contextKey == r.contextKey
			if (key == '[' || key == ']') && sameIP || (key == '{' || key == '}') && sameService {
				pos = j
				break
			}
		}
	case tcell.KeyEnter:
		v.focusRow(rows[pos].row)
		v.showBanReview = true
		v.showDetail(0, true)
		return
	default:
		return
	}
	v.banRow = rows[max(0, min(pos, len(rows)-1))].row
}

func (v *alertReview) renderBans() {
	rows, pos := v.banRows()
	var b strings.Builder
	b.WriteString("WAF ban reports | Receipt order\n")
	b.WriteString("Local blocking unverified. No evidence exported.\n")
	if v.filter != "" || v.address != "" || v.contextKey != "" || v.kind != 0 {
		b.WriteString("Filters active. Esc then c to see all retained rows.\n")
	}
	if v.evicted != 0 || v.missed != 0 {
		b.WriteString("Session gaps. Missing reports cannot be reviewed.\n")
	}
	if len(rows) == 0 {
		b.WriteString("\nNo visible BANNED report. Pending rows stay separate.")
	} else {
		fmt.Fprintf(&b, "Report %d of %d | Session row %d\n", pos+1, len(rows), rows[pos].item.number)
		if rows[pos].row == v.banLead && v.marker != nil {
			if later, ok := v.marker.GetReference().(terminalAlert); ok && later.number == v.selected {
				fmt.Fprintf(&b, "Same IP and service | %s row %d\n", later.code, later.number)
				b.WriteString("t Inspect later receipt   Enter Review ban report\n")
			}
		}
		b.WriteString("  Received UTC          Service\n")
		first := max(0, min(pos-2, len(rows)-5))
		for _, row := range rows[first:min(len(rows), first+5)] {
			item := row.item
			mark := " "
			if row.row == rows[pos].row {
				mark = ">"
			}
			fmt.Fprintf(&b, "%s %s   %s\n", mark, addressTimestamp(item.received), item.historyContext())
		}
		b.WriteString("Up/Down Move   Home/End First/last   PgUp/PgDn Page\n")
		b.WriteString("[ ] Same IP   { } Same service   Enter Review")
	}
	v.bans.SetText(b.String())
}
