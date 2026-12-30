package cmd

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
)

// Count the entire pending ring, including arrivals after the first
// match. Advancing must also retain the intervening filtered-out rows.
func (v *alertReview) pendingStep() (number uint64, advance, matches int) {
	for i := range v.count {
		item := v.pending[(v.first+i)%alertReviewLimit]
		if !v.matches(item) {
			continue
		}
		if matches == 0 {
			number, advance = item.number, i+1
		}
		matches++
	}
	return number, advance, matches
}

// Pin a session number and the loss counter only on explicit request.
// An arrival may change the counts, never the chosen receipt or prefix.
func (v *alertReview) previewStep() {
	v.stepTarget, _, _ = v.pendingStep()
	v.stepMissed = v.missed
	v.renderStep()
}

func (v *alertReview) renderStep() {
	number, advance, matches := v.pendingStep()
	var b strings.Builder
	b.WriteString("Next pending match | N Check again   Esc Back\n")
	if v.beforeStep == "health" && v.selected != 0 {
		fmt.Fprintf(&b, "Firewall review | Current session row %d", v.selected)
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "Current filters     Matches     All rows\nRetained            %7d     %8d\nPending             %7d     %8d\n\n",
		v.table.GetRowCount()-1, v.retained, matches, v.count)
	switch {
	case number != v.stepTarget || v.missed != v.stepMissed:
		b.WriteString("Buffer changed. Press N to review again.")
	case number == 0:
		b.WriteString("No pending match. Selection stays paused.")
	default:
		target := v.pending[(v.first+advance-1)%alertReviewLimit]
		kind := reportKinds[target.reportKind()]
		fmt.Fprintf(&b, "Target session row %d | %s\n%s\n", number, kind.label, kind.meaning)
		fmt.Fprintf(&b, "Rows to move %d | Retained rows to evict %d\n", advance, max(0, v.retained+advance-alertReviewLimit))
		fmt.Fprintf(&b, "Still pending %d | Matching %d\n\n", v.count-advance, matches-1)
		if v.beforeStep == "health" {
			b.WriteString("Enter Compare with the latest check. Stay paused.\n")
		} else {
			b.WriteString("Enter Advance and inspect. Stay paused.\n")
		}
		b.WriteString("Earlier arrivals move too, even if filtered out.")
	}
	v.step.SetText(b.String())
}

func (v *alertReview) stepKey(event *tcell.EventKey) {
	switch event.Key() {
	case tcell.KeyEscape:
		v.pages.SwitchToPage(v.beforeStep)
	case tcell.KeyRune:
		if event.Rune() == 'N' {
			v.previewStep()
		}
	case tcell.KeyEnter:
		number, advance, _ := v.pendingStep()
		if !v.paused || number == 0 || number != v.stepTarget || v.missed != v.stepMissed {
			v.renderStep()
			return
		}
		v.advancePending(advance)
		if v.beforeStep != "health" {
			v.showDetail(0, false)
			return
		}
		// Keep the firewall panel open. A detail underneath it belongs
		// to the old receipt, which may have left the retained window.
		if v.beforeHealth == "detail" {
			v.showDetail(0, false)
		}
		v.health.ScrollToBeginning()
		v.pages.SwitchToPage("health")
	}
}
