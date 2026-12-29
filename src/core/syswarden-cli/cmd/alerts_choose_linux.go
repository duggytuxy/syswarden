package cmd

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
)

// Zero removes just the kind. The final bucket is an unrecognized report,
// never a selectable code. A narrower source cannot offer another source.
func (v *alertReview) offersKind(kind int) bool {
	if kind == 0 {
		return true
	}
	if kind < 0 || kind >= len(reportKinds) {
		return false
	}
	k := reportKinds[kind-1]
	if v.filter == "WAF BANS" {
		return k.source == "WAF" && k.code == "BANNED"
	}
	return v.filter == "" || v.filter == k.source
}

func (v *alertReview) chooseKind(event *tcell.EventKey) {
	var step int
	switch event.Key() {
	case tcell.KeyEscape:
		v.pages.SwitchToPage("feed")
		return
	case tcell.KeyEnter:
		if v.offersKind(v.kindChoice) {
			v.setFilterKind(v.filter, v.address, v.contextKey, v.kindChoice)
			v.pages.SwitchToPage("feed")
		}
		return
	case tcell.KeyHome:
		v.kindChoice = 0
		return
	case tcell.KeyEnd:
		v.kindChoice = len(reportKinds)
		step = -1
	case tcell.KeyUp, tcell.KeyLeft:
		step = -1
	case tcell.KeyDown, tcell.KeyRight:
		step = 1
	default:
		return
	}
	for i := v.kindChoice + step; i >= 0 && i < len(reportKinds); i += step {
		if v.offersKind(i) {
			v.kindChoice = i
			return
		}
	}
}

// A preview ignores only the current report kind. It shows no individual
// fields and does not change following, the paused selection or collection.
func (v *alertReview) renderKindChoices() {
	count := func(window *[alertReviewLimit]terminalAlert, first, n int) [len(reportKinds)]int {
		var counts [len(reportKinds)]int
		for i := range n {
			item := window[(first+i)%alertReviewLimit]
			if v.matchesScope(item) {
				counts[0]++
				if kind := item.reportKind() + 1; kind < len(counts) {
					counts[kind]++
				}
			}
		}
		return counts
	}
	retained, pending := count(&v.history, v.oldest, v.retained), count(&v.pending, v.first, v.count)
	var b strings.Builder
	b.WriteString("Choose kind | Left/Right Move   Enter Apply   Esc Cancel\n")
	const format = "%-25s %9v %9v\n"
	fmt.Fprintf(&b, format, "Keep other filters", "Retained", "Pending")
	for kind := range retained {
		if !v.offersKind(kind) {
			continue
		}
		label := "All report kinds"
		if kind > 0 {
			label = reportKinds[kind-1].label
		}
		mark := "  "
		if kind == v.kindChoice {
			mark = "> "
		}
		fmt.Fprintf(&b, format, mark+label, retained[kind], pending[kind])
	}
	b.WriteString("All includes unknowns in scope. No block is verified.\n")
	if v.paused {
		b.WriteString("Paused. Arrivals stay pending until you step or resume.")
	} else {
		b.WriteString("Following. New receipts can change these counts.")
	}
	v.choices.SetText(b.String())
}
