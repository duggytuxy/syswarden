package cmd

import (
	"fmt"
	"regexp"
	"strings"
	"time"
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
	context, bans                       receiptPosition
	kernel, simulated, shadow, otherWAF int
	wideContext                         bool
	after                               banReceipts
}

// Group visible receipts by the most recent explicit report at or before
// the selection. This is a receipt interval, never a control lifetime.
type banReceipts struct {
	report                                                        terminalAlert
	index, detected, allowed, simulated, shadow, otherWAF, kernel int
	otherService, unknownService                                  int
	sameService, allowedService, detectedService                  receiptPosition
}

// Compare validated keys with the report, never a shortened feed label.
// Two missing service keys cannot match.
func (b *banReceipts) serviceMatch(r terminalAlert) string {
	switch {
	case b.report.historyContext() == "unavailable" || r.historyContext() == "unavailable":
		return "unknown"
	case b.report.contextKey == r.contextKey:
		return "same"
	default:
		return "other"
	}
}

func (b *banReceipts) add(r terminalAlert, index, row, selected int) {
	switch {
	case r.reportedBan():
		*b = banReceipts{report: r, index: index}
	case b.index == 0:
		return
	case r.source == "KERNEL":
		b.kernel++
	case r.source == "WAF":
		switch b.serviceMatch(r) {
		case "same":
			b.sameService.add(row, selected)
			switch r.code {
			case "ALLOWED":
				b.allowedService.add(row, selected)
			case "DETECTED":
				b.detectedService.add(row, selected)
			}
		case "other":
			b.otherService++
		default:
			b.unknownService++
		}
		switch r.code {
		case "DETECTED":
			b.detected++
		case "ALLOWED":
			b.allowed++
		case "SIMULATED-BAN":
			b.simulated++
		case "SHADOW-ALERT":
			b.shadow++
		default:
			b.otherWAF++
		}
	}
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
		if len(r.historyContext()) > 35 {
			w.wideContext = true
		}
		// The key includes the source and, when available, both the port
		// and protocol. Two identical display labels need not share a key.
		if knownContext && r.source == item.source && r.contextKey == item.contextKey {
			w.context.add(i, row)
		}
		switch {
		case r.reportedBan():
			w.bans.add(i, row)
		case r.source == "WAF" && r.code == "SIMULATED-BAN":
			w.simulated++
		case r.source == "WAF" && r.code == "SHADOW-ALERT":
			w.shadow++
		case r.source == "WAF":
			w.otherWAF++
		case r.source == "KERNEL":
			w.kernel++
		}
		if v.showBanReview && w.bans.next == 0 {
			w.after.add(r, w.bans.total, i, row)
		}
	}
	return w
}

func (v *alertReview) addressSummary(row int, item terminalAlert) string {
	w := v.addressWindow(row, item)
	if w.index == 0 {
		return ""
	}
	return fmt.Sprintf("\nSame IP in view: %d of %d | WAF bans: %d | Kernel: %d\n[ ] Same IP   < > WAF bans   a History   Receipt order only", w.index, w.total, w.bans.total, w.kernel)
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
	case '<':
		next = w.bans.previous
	case '>':
		next = w.bans.next
	case '(':
		next = w.after.sameService.previous
	case ')':
		next = w.after.sameService.next
	case 'u':
		next = w.after.allowedService.next
	case 'U':
		next = w.after.allowedService.previous
	case 'd':
		next = w.after.detectedService.next
	case 'D':
		next = w.after.detectedService.previous
	}
	if w.index > 0 && next > 0 {
		v.showDetail(next-row, v.showAddress)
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

func addressTimestamp(at time.Time) string {
	at = at.UTC()
	if at.IsZero() || at.Year() < 0 || at.Year() > 9999 {
		return "unavailable"
	}
	return at.Format("2006-01-02 15:04:05")
}

// Compare the local UTC receipts only. Source clocks may disagree, and
// the previous matching receipt can be outside the displayed neighborhood.
func receiptInterval(previous, current time.Time, first bool) string {
	if first {
		return "first"
	}
	if previous.IsZero() || current.IsZero() {
		return "unavailable"
	}
	d := current.UTC().Sub(previous.UTC())
	switch {
	case d < 0:
		return "earlier"
	case d == 0:
		return "0s"
	case d < time.Second:
		return "under 1s"
	case d > 24*time.Hour:
		return "over 24h"
	default:
		return d.Truncate(time.Second).String()
	}
}

// Show a bounded neighborhood in receipt order. Source clocks are not
// comparable and a later observation cannot revoke or confirm a ban.
func (v *alertReview) addressHistory(row int, item terminalAlert) string {
	w := v.addressWindow(row, item)
	if w.index == 0 {
		return ""
	}
	if v.showBanReview {
		return v.banReview(w, item)
	}
	// At 80 columns, 43 of the 78 inner cells precede the context.
	// Reserve a second line for long kernel keys without shortening them.
	limit := 7
	if w.wideContext && !v.showAddressTimes {
		limit = 3
	}
	first := max(1, min(w.index-limit/2, w.total-limit+1))
	last := min(first+limit-1, w.total)
	var out strings.Builder
	fmt.Fprintf(&out, "Address history | %d of %d | READ ONLY | Current enforcement: unverified.\nSource IP: %s", w.index, w.total, item.ip)
	if w.bans.index > 0 {
		fmt.Fprintf(&out, " | Ban report %d of %d", w.bans.index, w.bans.total)
	}
	fmt.Fprintf(&out, "\nWAF bans: %d | Simulated: %d | Shadow: %d | Other WAF: %d | Kernel: %d\n",
		w.bans.total, w.simulated, w.shadow, w.otherWAF, w.kernel)
	fmt.Fprintf(&out, "Visible receipts %d to %d", first, last)
	if v.filter != "" || v.contextKey != "" || v.address != "" || v.kind != 0 {
		out.WriteString(" | Filters active")
	}
	if v.evicted != 0 || v.missed != 0 {
		out.WriteString(" | Session gaps, IPs unknown")
	}
	if v.showAddressTimes {
		out.WriteString("\n  Received UTC        Source Observation      Reported UTC        Since prior\n")
	} else {
		out.WriteString("\n  Received UTC        Source Observation   Context\n")
	}
	pos := 0
	var previous time.Time
	for i := 1; i < v.table.GetRowCount(); i++ {
		entry, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || !v.matches(entry) {
			return ""
		}
		if entry.ip != item.ip {
			continue
		}
		pos++
		prior := previous
		previous = entry.received
		if pos < first || pos > last {
			continue
		}
		marker := " "
		if i == row {
			marker = ">"
		}
		if v.showAddressTimes {
			fmt.Fprintf(&out, "%s %-19s %-6s %-16s %-19s %s\n", marker, addressTimestamp(entry.received), entry.source, entry.code,
				addressTimestamp(entry.reported), receiptInterval(prior, entry.received, pos == 1))
		} else {
			fmt.Fprintf(&out, "%s %s %-6s %-13s %s\n", marker, addressTimestamp(entry.received), entry.source, entry.code, entry.historyContext())
		}
	}
	if w.context.total > 1 {
		fmt.Fprintf(&out, "Same IP and context: %d of %d   { Previous   } Next\n", w.context.index, w.context.total)
	}
	toggle := "Times"
	if v.showAddressTimes {
		toggle = "Context"
	}
	fmt.Fprintf(&out, "[ ] Same IP  < > WAF bans  t %s  r Review  Esc Detail  Receipt order only", toggle)
	return out.String()
}

func (v *alertReview) banReview(w addressWindow, item terminalAlert) string {
	b := w.after
	if b.index > 0 && v.statusWidth > 0 && v.statusWidth < 78 {
		return v.narrowBanReview(w, item)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "WAF ban review | READ ONLY | Current enforcement: unverified.\nSource IP: %s", item.ip)
	if b.index > 0 && !item.reportedBan() && item.source == "WAF" {
		fmt.Fprintf(&out, " | Selected service: %s", b.serviceMatch(item))
	}
	fmt.Fprintf(&out, "\nSelected session row %d | %s %s\n", item.number, item.source, item.code)
	if b.index == 0 {
		out.WriteString("No visible ban report at or before this receipt.\n")
		if w.bans.next > 0 {
			out.WriteString("Press > to inspect the first visible report for this IP.\n")
		}
	} else {
		fmt.Fprintf(&out, "Ban report %d of %d | Session row %d\nReceived UTC %s",
			b.index, w.bans.total, b.report.number, addressTimestamp(b.report.received))
		if !item.reportedBan() {
			elapsed := receiptInterval(b.report.received, item.received, false)
			if elapsed == "earlier" {
				elapsed = "clock reversed"
			}
			fmt.Fprintf(&out, " | To selected receipt: %s", elapsed)
		}
		out.WriteByte('\n')
		fmt.Fprintf(&out, "Reported service: %s", b.report.historyContext())
		if b.sameService.index > 0 {
			fmt.Fprintf(&out, " | Match %d of %d", b.sameService.index, b.sameService.total)
		}
		out.WriteByte('\n')
		end := "through the end of the view"
		if w.bans.next > 0 {
			end = "before the next visible ban report"
		}
		count := b.detected + b.allowed + b.simulated + b.shadow + b.otherWAF + b.kernel
		fmt.Fprintf(&out, "Later receipts for this IP: %d %s\n", count, end)
		fmt.Fprintf(&out, "WAF detected: %d | Allowed: %d | Simulated: %d | Shadow: %d\nOther WAF: %d | Kernel: %d",
			b.detected, b.allowed, b.simulated, b.shadow, b.otherWAF, b.kernel)
		if b.allowedService.total+b.detectedService.total > 0 {
			fmt.Fprintf(&out, " | Same service  u/U Allowed %d  d/D Detected %d", b.allowedService.total, b.detectedService.total)
		}
		fmt.Fprintf(&out, "\nWAF service: %d same | %d other | %d unknown",
			b.sameService.total, b.otherService, b.unknownService)
		if b.sameService.total > 0 {
			out.WriteString("   ( ) Same service")
		}
		out.WriteByte('\n')
	}
	if v.filter != "" || v.contextKey != "" || v.address != "" || v.kind != 0 {
		out.WriteString("Filters active. Hidden reports cannot split this view.\n")
	}
	if v.evicted != 0 || v.missed != 0 {
		out.WriteString("Session gaps, IPs unknown.\n")
	}
	out.WriteString("Receipt order only. Expiry and removal are unknown.\n")
	out.WriteString("[ ] Same IP  < > WAF bans  r History  Esc Detail  p Resume")
	return out.String()
}

// Leave the gap warning and navigation visible at 60 columns. Use the same
// receipt interval and counts as the wider review, including exact services.
func (v *alertReview) narrowBanReview(w addressWindow, item terminalAlert) string {
	b := w.after
	var out strings.Builder
	fmt.Fprintf(&out, "WAF ban review | Current enforcement: unverified.\nSource IP: %s\n", item.ip)
	fmt.Fprintf(&out, "Selected row %d | %s %s\n", item.number, item.source, item.code)
	fmt.Fprintf(&out, "Ban report %d of %d | Session row %d\n", b.index, w.bans.total, b.report.number)
	fmt.Fprintf(&out, "Received UTC %s", addressTimestamp(b.report.received))
	if !item.reportedBan() {
		fmt.Fprintf(&out, " | To row: %s", receiptInterval(b.report.received, item.received, false))
	}
	fmt.Fprintf(&out, "\nService: %s", b.report.historyContext())
	if !item.reportedBan() && item.source == "WAF" {
		fmt.Fprintf(&out, " | %s", b.serviceMatch(item))
	}
	end := "through end of view"
	if w.bans.next > 0 {
		end = "before next visible ban"
	}
	fmt.Fprintf(&out, "\nLater for this IP %s\n", end)
	fmt.Fprintf(&out, "WAF detected %d  Allowed %d  Simulated %d  Shadow %d\n", b.detected, b.allowed, b.simulated, b.shadow)
	fmt.Fprintf(&out, "Other WAF %d  Kernel %d\n", b.otherWAF, b.kernel)
	fmt.Fprintf(&out, "Service: %d same  %d other  %d unknown\n", b.sameService.total, b.otherService, b.unknownService)
	fmt.Fprintf(&out, "Same service   u/U Allowed %d   d/D Detected %d\n", b.allowedService.total, b.detectedService.total)
	if v.filter != "" || v.address != "" || v.contextKey != "" || v.kind != 0 {
		out.WriteString("Filters active. ")
	}
	if v.evicted != 0 || v.missed != 0 {
		out.WriteString("Session gaps. ")
	}
	out.WriteString("Receipt order only.\n[ ] Same IP   < > WAF bans   ( ) Same service   r History")
	return out.String()
}
