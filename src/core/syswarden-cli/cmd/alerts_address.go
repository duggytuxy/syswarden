package cmd

import "fmt"

// Scan only the frozen, filtered table. Pending receipts and evicted data
// must never contribute to a count or to a navigation target.
type addressWindow struct {
	index, total, previous, next int
	bans, kernel                 int
}

func (v *alertReview) addressWindow(row int, item terminalAlert) addressWindow {
	var w addressWindow
	if !v.paused || item.ip == "unavailable" || terminalAlertIP(item.ip) != item.ip ||
		row < 1 || row >= v.table.GetRowCount() || v.marker == nil || v.table.GetCell(row, 0) != v.marker {
		return w
	}
	for i := 1; i < v.table.GetRowCount(); i++ {
		r, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || !v.matches(r) || (i == row && (r.number != v.selected || r != item)) {
			return addressWindow{}
		}
		if r.ip != item.ip {
			continue
		}
		w.total++
		if r.source == "WAF" && r.code == "BANNED" {
			w.bans++
		}
		if r.source == "KERNEL" {
			w.kernel++
		}
		switch {
		case i < row:
			w.previous = i
		case i == row:
			w.index = w.total
		case w.next == 0:
			w.next = i
		}
	}
	return w
}

func (v *alertReview) addressSummary(row int, item terminalAlert) string {
	w := v.addressWindow(row, item)
	if w.index == 0 {
		return ""
	}
	return fmt.Sprintf("\n\nSame IP in view: %d of %d | WAF bans: %d | Kernel: %d\n[ Previous   ] Next   Receipt order only", w.index, w.total, w.bans, w.kernel)
}

func (v *alertReview) stepAddress(forward bool) {
	if v.marker == nil {
		return
	}
	item, ok := v.marker.GetReference().(terminalAlert)
	if !ok {
		return
	}
	row, _ := v.table.GetSelection()
	w := v.addressWindow(row, item)
	next := w.previous
	if forward {
		next = w.next
	}
	if w.index > 0 && next > 0 {
		v.showDetail(next - row)
	}
}
