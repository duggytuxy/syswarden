package cmd

import (
	"fmt"
	"regexp"
	"strings"
)

type receiptPosition struct {
	index, total, previous, next int
}

func (p *receiptPosition) add(row, selected int) {
	p.total++
	switch {
	case row < selected:
		p.previous = row
	case row == selected:
		p.index = p.total
	case p.next == 0:
		p.next = row
	}
}

// Scan only the frozen, filtered table. Pending receipts and evicted data
// must never contribute to a count or to a navigation target.
type addressWindow struct {
	receiptPosition
	context      receiptPosition
	bans, kernel int
}

func (v *alertReview) addressWindow(row int, item terminalAlert) addressWindow {
	var w addressWindow
	if !v.paused || item.ip == "unavailable" || terminalAlertIP(item.ip) != item.ip ||
		row < 1 || row >= v.table.GetRowCount() || v.marker == nil || v.table.GetCell(row, 0) != v.marker {
		return w
	}
	knownContext := item.historyContext() != "unavailable"
	for i := 1; i < v.table.GetRowCount(); i++ {
		r, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || !v.matches(r) || (i == row && (r.number != v.selected || r != item)) {
			return addressWindow{}
		}
		if r.ip != item.ip {
			continue
		}
		w.add(i, row)
		// The key includes the source and, when available, both the port
		// and protocol. Two identical display labels need not share a key.
		if knownContext && r.source == item.source && r.contextKey == item.contextKey {
			w.context.add(i, row)
		}
		if r.source == "WAF" && r.code == "BANNED" {
			w.bans++
		}
		if r.source == "KERNEL" {
			w.kernel++
		}
	}
	return w
}

func (v *alertReview) addressSummary(row int, item terminalAlert) string {
	w := v.addressWindow(row, item)
	if w.index == 0 {
		return ""
	}
	return fmt.Sprintf("\n\nSame IP in view: %d of %d | WAF bans: %d | Kernel: %d\n[ Previous   ] Next   Receipt order only   a History", w.index, w.total, w.bans, w.kernel)
}

func (v *alertReview) stepAddress(key rune) {
	if v.marker == nil {
		return
	}
	item, ok := v.marker.GetReference().(terminalAlert)
	if !ok {
		return
	}
	row, _ := v.table.GetSelection()
	w := v.addressWindow(row, item)
	var next int
	switch key {
	case '[':
		next = w.previous
	case ']':
		next = w.next
	case '{':
		next = w.context.previous
	case '}':
		next = w.context.next
	}
	if w.index > 0 && next > 0 {
		v.showDetail(next - row)
	}
}

// Only display context derived from an exact, supported parser key. Never
// fall back to a source line or to the abbreviated label used by the feed.
var historyKernelKey = regexp.MustCompile(`^(?:CATCH ALL|[A-Za-z0-9][A-Za-z0-9_-]{0,31}) (?:PORT: [0-9]{1,5}(?: PROTO: [A-Za-z0-9]{1,12})?|PROTO: [A-Za-z0-9]{1,12})$`)

func (item terminalAlert) historyContext() string {
	value, ok := strings.CutPrefix(item.contextKey, item.source+" ")
	if ok && ((item.source == "WAF" && alertLabel.MatchString(value)) ||
		(item.source == "KERNEL" && historyKernelKey.MatchString(value))) {
		return value
	}
	return "unavailable"
}

// Show a bounded neighborhood in receipt order. Source clocks are not
// comparable and a later observation cannot revoke or confirm a ban.
func (v *alertReview) addressHistory(row int, item terminalAlert) string {
	w := v.addressWindow(row, item)
	if w.index == 0 {
		return ""
	}
	const limit = 7
	first := max(1, min(w.index-limit/2, w.total-limit+1))
	last := min(first+limit-1, w.total)
	var out strings.Builder
	fmt.Fprintf(&out, "Address history | %d of %d | READ ONLY\nSource IP: %s\n", w.index, w.total, item.ip)
	fmt.Fprintf(&out, "WAF bans: %d | Kernel: %d | Visible receipts %d to %d\n\n", w.bans, w.kernel, first, last)
	if v.filter != "" || v.contextKey != "" || v.address != "" {
		out.WriteString("Filters active. Totals cover matching receipts only.\n")
	}
	if v.evicted != 0 || v.missed != 0 {
		out.WriteString("Session gaps. Missing receipts cannot be attributed to this IP.\n")
	}
	out.WriteString("  Received UTC          Source   Observation    Context\n")
	pos := 0
	for i := 1; i < v.table.GetRowCount(); i++ {
		entry, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || !v.matches(entry) {
			return ""
		}
		if entry.ip != item.ip {
			continue
		}
		pos++
		if pos < first || pos > last {
			continue
		}
		marker := " "
		if i == row {
			marker = ">"
		}
		fmt.Fprintf(&out, "%s %s  %-7s  %-13s  %s\n", marker, entry.received.UTC().Format("2006-01-02 15:04:05"), entry.source, entry.code, entry.historyContext())
	}
	if w.context.total > 1 {
		fmt.Fprintf(&out, "\nSame IP and context: %d of %d   { Previous   } Next", w.context.index, w.context.total)
	}
	out.WriteString("\nReceipt order only. Current enforcement: unverified.\n[ Previous   ] Next   a / Esc Detail   p Resume")
	return out.String()
}
