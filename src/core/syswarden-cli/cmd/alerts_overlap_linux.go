package cmd

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
)

// A kind limits only the pause trigger. Do not hide either source or
// accept anything other than a recognized WAF action on the local pipe.
var pairOrders = [...]struct{ choice, label, later string }{
	{dashboardWatchBoth, "Either source first", ""},
	{"K2W+ALL", "Kernel then WAF", "WAF"},
	{"W2K+ALL", "WAF then kernel", "KERNEL"},
}

func overlapChoice(choice string) (string, int, bool) {
	for i, order := range pairOrders {
		if choice == order.choice {
			return "", i, true
		}
		code, ok := strings.CutPrefix(choice, order.choice+"+")
		if ok && (terminalAlert{source: "WAF", code: code}).knownReport() {
			return code, i, true
		}
	}
	return "", 0, false
}

func (v *alertReview) changePairKind(forward bool) {
	// The empty code means any recognized WAF action.
	options := []string{""}
	pick := 0
	for _, k := range reportKinds {
		if k.source == "WAF" && k.code != "JSON ERROR" {
			options = append(options, k.code)
			if k.code == v.pairWAF {
				pick = len(options) - 1
			}
		}
	}
	if forward {
		pick++
	} else {
		pick--
	}
	if pick >= 0 && pick < len(options) {
		v.pairWAF, v.repeatFrom = options[pick], v.seen+1
		v.updateStatus()
	}
}

func (v *alertReview) pairCandidate(item terminalAlert) bool {
	return item.knownReport() && v.matches(item) &&
		(item.source == "KERNEL" || v.pairWAF == "" || item.code == v.pairWAF)
}

// Only an optional address filter can match both sources.
func (v *alertReview) allowsOverlap() bool {
	return v.filter == "" && v.kind == 0 && v.contextKey == ""
}

// Search the current filtered window in delivery order. The watch supplies
// a lower bound. Paused review can also compare older retained receipts.
func (v *alertReview) previousSourceRow(row int, item terminalAlert, first uint64) (target, total int) {
	later := pairOrders[v.pairOrder].later
	if later != "" && item.source != later || !v.pairCandidate(item) || item.ip == "unavailable" || item.ip != terminalAlertIP(item.ip) {
		return 0, 0
	}
	for i := row - 1; i > 0; i-- {
		prior, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || prior.number < first {
			break
		}
		if prior.source != item.source && prior.ip == item.ip && v.pairCandidate(prior) {
			if total == v.pairOffset {
				target = i
				if !v.paused {
					return target, 1
				}
			}
			total++
		}
	}
	return target, total
}

func (v *alertReview) overlapRows() (int, int, int) {
	if !v.paused || !v.allowsOverlap() || v.marker == nil {
		return 0, 0, 0
	}
	row, _ := v.table.GetSelection()
	item, ok := v.marker.GetReference().(terminalAlert)
	if !ok || item.number != v.selected || row < 1 || row >= v.table.GetRowCount() || v.table.GetCell(row, 0) != v.marker {
		return 0, 0, 0
	}
	target, total := v.previousSourceRow(row, item, v.pairFrom)
	return target, row, total
}

func (v *alertReview) overlapKey(event *tcell.EventKey) bool {
	switch event.Key() {
	case tcell.KeyLeft, tcell.KeyRight:
		v.pickEarlier = event.Key() == tcell.KeyLeft
	case tcell.KeyUp, tcell.KeyDown, tcell.KeyHome, tcell.KeyEnd:
		first, _, total := v.overlapRows()
		if first != 0 {
			switch event.Key() {
			case tcell.KeyUp:
				v.pairOffset = min(total-1, v.pairOffset+1)
			case tcell.KeyDown:
				v.pairOffset = max(0, v.pairOffset-1)
			case tcell.KeyHome:
				v.pairOffset = total - 1
			case tcell.KeyEnd:
				v.pairOffset = 0
			}
			v.pickEarlier = true
		}
	case tcell.KeyEnter:
		first, last, _ := v.overlapRows()
		if first != 0 {
			if v.pickEarlier {
				v.focusRow(first)
			} else {
				v.focusRow(last)
			}
			v.showDetail(0, false)
		}
	default:
		return false
	}
	return true
}

func (v *alertReview) renderOverlap() {
	const title = "Same IP in both sources | Enforcement unverified.\n"
	first, last, total := v.overlapRows()
	if first == 0 {
		v.health.SetText(title + "\nNo earlier match from the other source in this view.\nUse ALL with only an optional IP filter.\nEsc to select a known report with an IP, then press B.")
		return
	}
	var b strings.Builder
	b.WriteString(title + "Left/Right Choose a receipt   Enter Inspect\n")
	fmt.Fprintf(&b, "Up/Down Earlier match %d of %d   Home/End First/last\n", total-v.pairOffset, total)
	if v.pairFrom != 0 {
		if v.pairWAF != "" {
			fmt.Fprintf(&b, "Watch matched %s | ", v.pairWAF)
		} else {
			b.WriteString("Watch matched | ")
		}
		b.WriteString(pairOrders[v.pairOrder].label + "\n")
	}
	var prior terminalAlert
	for _, row := range []int{first, last} {
		item, ok := v.table.GetCell(row, 0).GetReference().(terminalAlert)
		if !ok {
			v.health.SetText(title + "Comparison unavailable.")
			return
		}
		mark := " "
		if (row == first) == v.pickEarlier {
			mark = ">"
		}
		kind := reportKinds[item.reportKind()]
		fmt.Fprintf(&b, "%s Session row %d | %s\n  Received UTC %s\n  %s\n", mark, item.number, kind.label, addressTimestamp(item.received), kind.meaning)
		if row == first {
			b.WriteByte('\n')
			prior = item
			continue
		}
		elapsed := receiptInterval(prior.received, item.received, false)
		if elapsed == "earlier" {
			elapsed = "clock reversed"
		}
		fmt.Fprintf(&b, "Receipt interval %s | Delivery order only\n", elapsed)
	}
	if v.evicted != 0 || v.missed != 0 {
		b.WriteString("Session gaps. Lost receipts cannot be compared.\n")
	}
	b.WriteString("A shared IP cannot prove a common incident or block.")
	v.health.SetText(b.String())
}
