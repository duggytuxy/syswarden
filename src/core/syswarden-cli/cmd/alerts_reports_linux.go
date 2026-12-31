package cmd

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
)

// Use the parser's closed codes. An unrecognized action, a malformed
// record and an observation without an IP all retain their own row.
var reportKinds = [...]struct{ source, code, label, meaning string }{
	{"KERNEL", "OBSERVATION", "Kernel observation", "A log entry alone cannot prove a packet was dropped."},
	{"WAF", "DETECTED", "WAF detection", "The sensor detected activity. Check the response."},
	{"WAF", "BANNED", "WAF ban report", "WAF reported a ban. Verify its owner and expiry."},
	{"WAF", "SIMULATED-BAN", "WAF simulation", "A simulated ban cannot establish a live block."},
	{"WAF", "SHADOW-ALERT", "WAF shadow alert", "Shadow reporting cannot establish a live block."},
	{"WAF", "ALLOWED", "WAF allow report", "This report cannot prove policy intent or removal."},
	{"WAF", "COMPLIANCE-OK", "Compliance OK", "A compliance result cannot establish packet delivery."},
	{"WAF", "COMPLIANCE-DRIFT", "Compliance drift", "Compare the reported drift with the approved policy."},
	{"WAF", "JSON ERROR", "WAF JSON error", "Decoding failed. Check the source and collection gaps."},
	{"", "", "Unknown report", "Missing or ambiguous evidence. Check the source."},
}

func (item terminalAlert) reportKind() int {
	for i, k := range reportKinds {
		if item.source == k.source && item.code == k.code {
			return i
		}
	}
	return len(reportKinds) - 1
}

func (item terminalAlert) knownReport() bool {
	return item.code != "JSON ERROR" && item.reportKind() < len(reportKinds)-1
}

// Retained row positions refer to the filtered, paused table. Pending
// arrivals and session losses have no position in that table.
func (v *alertReview) renderReports() {
	var retained, pending [len(reportKinds)]int
	clear(v.reportRows[:])
	row := 0
	for i := range v.retained {
		item := v.history[(v.oldest+i)%alertReviewLimit]
		if v.matches(item) {
			row++
			k := item.reportKind()
			retained[k]++
			v.reportRows[k] = row
		}
	}
	for i := range v.count {
		item := v.pending[(v.first+i)%alertReviewLimit]
		if v.matches(item) {
			pending[item.reportKind()]++
		}
	}
	var b strings.Builder
	b.WriteString("Reports | x/Esc Back   [ ] Kind   Left/Right Receipt\n")
	const format = "%-22s %9v %9v\n"
	fmt.Fprintf(&b, format, "Current filter", "Retained", "Pending")
	for i, k := range reportKinds {
		mark := "  "
		if v.reportPick == i+1 {
			mark = "> "
		}
		fmt.Fprintf(&b, format, mark+k.label, retained[i], pending[i])
	}
	b.WriteString("Rows only. Active controls and expiry are unknown.\n")
	if row, total := v.reportTarget(); row != 0 {
		fmt.Fprintf(&b, "Receipt %d/%d | Filtered row %d | Enter Inspect", total-v.reportOffset, total, row)
	} else {
		b.WriteString("g Gaps   m Ages   v Firewall   p Resume")
	}
	v.health.SetText(b.String())
}

// The paused table is in receipt order. Count back from the newest match
// and validate every row against the active filter. This also handles two
// identical reports with the same timestamp and no usable address.
func (v *alertReview) reportTarget() (row, total int) {
	if !v.paused || v.reportPick < 1 || v.reportPick > len(reportKinds) {
		return 0, 0
	}
	for i := v.table.GetRowCount() - 1; i > 0; i-- {
		item, ok := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if !ok || !v.matches(item) {
			return 0, 0
		}
		if item.reportKind()+1 == v.reportPick {
			if total == v.reportOffset {
				row = i
			}
			total++
		}
	}
	return row, total
}

func (v *alertReview) moveReport(key tcell.Key) {
	row, total := v.reportTarget()
	if row == 0 {
		return
	}
	switch key {
	case tcell.KeyLeft:
		v.reportOffset = min(total-1, v.reportOffset+1)
	case tcell.KeyRight:
		v.reportOffset = max(0, v.reportOffset-1)
	case tcell.KeyHome:
		v.reportOffset = total - 1
	case tcell.KeyEnd:
		v.reportOffset = 0
	}
}
