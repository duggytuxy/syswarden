package cmd

import (
	"fmt"
	"strings"
)

// Use the parser's closed codes. An unrecognized action, a malformed
// record and an observation without an IP all retain their own row.
var reportKinds = [...]struct{ source, code, label string }{
	{"KERNEL", "OBSERVATION", "Kernel observation"},
	{"WAF", "DETECTED", "WAF detection"},
	{"WAF", "BANNED", "WAF ban report"},
	{"WAF", "SIMULATED-BAN", "WAF simulation"},
	{"WAF", "SHADOW-ALERT", "WAF shadow alert"},
	{"WAF", "ALLOWED", "WAF allowance"},
	{"WAF", "COMPLIANCE-OK", "Compliance OK"},
	{"WAF", "COMPLIANCE-DRIFT", "Compliance drift"},
	{"WAF", "JSON ERROR", "WAF JSON error"},
	{"", "", "Unknown report"},
}

func (item terminalAlert) reportKind() int {
	for i, k := range reportKinds {
		if item.source == k.source && item.code == k.code {
			return i
		}
	}
	return len(reportKinds) - 1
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
	b.WriteString("Reports | x/Esc Back | [ ] Pick   Enter Latest retained\n")
	const format = "%-22s %9v %9v\n"
	fmt.Fprintf(&b, format, "Current filter", "Retained", "Pending")
	for i, k := range reportKinds {
		mark := "  "
		if v.reportPick == i+1 {
			mark = "> "
		}
		fmt.Fprintf(&b, format, mark+k.label, retained[i], pending[i])
	}
	b.WriteString("Rows only. Active controls and expiry are unknown.\ng Gaps   m Ages   v Firewall   p Resume")
	v.health.SetText(b.String())
}
