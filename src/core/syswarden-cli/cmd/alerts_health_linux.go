//go:build linux

package cmd

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Keep three changes per path so a noisy path cannot displace the other
// path's history. Values come from the validated topology projection only.
type topologyHistory [3]string

func (h *topologyHistory) push(noticed time.Time, from, to string) {
	copy(h[1:], h[:])
	h[0] = noticed.UTC().Format(time.DateTime) + " " + from + " -> " + to
}

func (h topologyHistory) lines(label string, total int) string {
	n := 0
	for n < len(h) && h[n] != "" {
		n++
	}
	if total > n {
		label += " | earlier changes omitted"
	}
	if n == 0 {
		return label + "\nNo retained changes"
	}
	return label + "\n" + strings.Join(h[:n], "\n")
}

func healthTime(at, now time.Time) string {
	stamp, _ := healthTimestamp(at, now, time.DateTime)
	return stamp
}

func healthTimestamp(at, now time.Time, layout string) (string, bool) {
	if at.IsZero() {
		return "none", false
	}
	if at.UTC().Year() < 1970 || at.UTC().Year() > 9999 || at.UTC().After(now.UTC()) {
		return "clock conflict", false
	}
	return at.UTC().Format(layout), true
}

// Evaluate the source and topology clocks on the same draw. This page
// neither starts another probe nor infers a heartbeat from a quiet stream.
func (v *alertReview) renderHealth(p *topologyPanel, now time.Time) {
	page, _ := v.pages.GetFrontPage()
	if page == "bans" {
		v.renderBans()
		return
	}
	if page == "step" {
		v.renderStep()
		return
	}
	if page == "kinds" {
		v.renderKindChoices()
		return
	}
	if page != "health" {
		return
	}
	if v.showOverlap {
		v.renderOverlap()
		return
	}
	if v.showGroup {
		v.renderGroup()
		return
	}
	if v.showReports {
		v.renderReports()
		return
	}
	if v.showChecks {
		v.renderChecks(p, now)
		return
	}
	if v.showAges {
		v.renderAges(now.UTC())
		return
	}
	if v.showStats {
		v.renderStats()
		return
	}
	if v.showGaps {
		v.renderGaps()
		return
	}
	check := "unavailable"
	if p.sample.CapturedUnixMS > 0 {
		check = healthTime(time.UnixMilli(p.sample.CapturedUnixMS), now)
	}
	declared := ""
	if p.showDeclared {
		declared = "Declared rules: " + p.sample.declaredStatus(p.statusAt(now)) + " | Reachability unverified.\n"
	}
	v.health.SetText(fmt.Sprintf("Health | Drawn (UTC) %s | h/Esc Back\n"+
		"Last accepted receipts (UTC, all filters). No heartbeat.\n"+
		"KERNEL %s | WAF %s\n"+
		"NFT check start (UTC) %s | %s limit\n"+
		"%sPast changes (UTC when noticed), newest %d per path\n"+
		"%s\n%s\nHistory cannot verify packet delivery or blocking.",
		healthTime(now, now), healthTime(v.lastKernel, now), healthTime(v.lastWAF, now),
		check, topologyAge, declared, len(p.localHistory),
		p.localHistory.lines("Local (input/ingress)", p.changes),
		p.forwardHistory.lines("Forward", p.forwardChanges)))
}

// Recompute matches from the two bounded windows only while visible. A
// filter can change while rows are pending. A session loss cannot be
// reassigned to the current address or the incoming row.
func (v *alertReview) renderGaps() {
	type summary struct {
		line                    string
		unique, missing, shared int
	}
	window := func(label string, rows *[alertReviewLimit]terminalAlert, first, n int) summary {
		var total, matching alertSourceCounts
		// Deduplicate across sources within this window only. Unknown
		// addresses count as rows, never as a shared synthetic address.
		seen := make(map[netip.Addr]alertSourceCounts)
		var result summary
		for i := range n {
			item := rows[(first+i)%alertReviewLimit]
			total.add(item.source)
			if !v.matches(item) {
				continue
			}
			matching.add(item.source)
			if addr, err := netip.ParseAddr(item.ip); err == nil && addr.Zone() == "" {
				sources := seen[addr]
				sources.add(item.source)
				seen[addr] = sources
			} else {
				result.missing++
			}
		}
		result.unique = len(seen)
		for _, counts := range seen {
			if counts.kernel != 0 && counts.waf != 0 {
				result.shared++
			}
		}
		result.line = fmt.Sprintf("%-10s %20s %20s", label,
			fmt.Sprintf("%d/%d", matching.kernel, total.kernel),
			fmt.Sprintf("%d/%d", matching.waf, total.waf))
		return result
	}
	retained := window("Retained", &v.history, v.oldest, v.retained)
	pending := window("Pending", &v.pending, v.first, v.count)
	v.health.SetText(fmt.Sprintf("Rows and gaps by source | g/Esc Back | h Health\n"+
		"Current filter matches / total rows in each window\n"+
		"%-10s %20s %20s\n%s\n%s\n"+
		"Unique IPs %d/%d | No IP rows %d/%d (retained/pending)\n"+
		"IPs in both sources %d/%d (retained/pending)\n"+
		"Session losses across all filters\n"+
		"%-10s %20s %20s\n%-10s %20d %20d\n%-10s %20d %20d\n"+
		"Missed rows overflowed the pending buffer.\n"+
		"Evicted rows aged out of the retained window.\n"+
		"Counts include JSON errors. Upstream loss is unknown.",
		"", "KERNEL", "WAF",
		retained.line, pending.line, retained.unique, pending.unique, retained.missing, pending.missing,
		retained.shared, pending.shared,
		"", "KERNEL", "WAF",
		"Missed", v.missedBy.kernel, v.missedBy.waf,
		"Evicted", v.evictedBy.kernel, v.evictedBy.waf))
}

// Both buffers are bounded and owned by the UI loop. Count matching
// rows, including malformed observations, without displaying row values.
func (v *alertReview) renderStats() {
	type totals struct{ rows, ipv4, ipv6, missing, context, reported int }
	window := func(rows *[alertReviewLimit]terminalAlert, first, n int) string {
		var kernel, waf totals
		for i := range n {
			item := rows[(first+i)%alertReviewLimit]
			if !v.matches(item) {
				continue
			}
			var row *totals
			switch item.source {
			case "KERNEL":
				row = &kernel
			case "WAF":
				row = &waf
			default:
				continue
			}
			row.rows++
			addr, err := netip.ParseAddr(item.ip)
			switch {
			case err != nil || addr.Zone() != "":
				row.missing++
			case addr.Is4():
				row.ipv4++
			default:
				row.ipv6++
			}
			if item.contextKey != "" {
				row.context++
			}
			if !item.reported.IsZero() {
				row.reported++
			}
		}
		line := func(source string, r totals) string {
			return fmt.Sprintf("%-6s %4d %5d %5d %6d %7d %8d", source, r.rows, r.ipv4, r.ipv6, r.missing, r.context, r.reported)
		}
		return line("KERNEL", kernel) + "\n" + line("WAF", waf)
	}
	const header = "Source Rows  IPv4  IPv6  No IP Context Reported"
	v.health.SetText("Source totals | o/Esc Back | g Gaps | h Health m Ages\n" +
		"Retained matches\n" + header + "\n" + window(&v.history, v.oldest, v.retained) + "\n" +
		"Pending matches\n" + header + "\n" + window(&v.pending, v.first, v.count) + "\n\n" +
		"IP columns count rows, including repeats.\n" +
		"Context counts rows with a usable filter key.\n" +
		"Reported counts rows with a source timestamp.\n" +
		"Source times do not prove order or enforcement.")
}

// Draw from the two bounded rings. The receipt clock is local. Reported
// event times can be absent or unrelated to the start of this session.
func (v *alertReview) renderAges(now time.Time) {
	var rows [6]int
	count := func(items *[alertReviewLimit]terminalAlert, start, n int, retained bool) [6]int {
		var counts [6]int
		row := 0
		for i := range n {
			item := items[(start+i)%alertReviewLimit]
			if !v.matches(item) {
				continue
			}
			row++
			at := item.received.UTC()
			band := 5
			if at.Year() >= 1970 && at.Year() <= 9999 && now.Year() >= 1970 && now.Year() <= 9999 && !at.After(now) {
				age := now.Unix() - at.Unix()
				band = 0
				for _, limit := range [...]int64{60, 300, 3600, 86400} {
					if age < limit {
						break
					}
					band++
				}
			}
			counts[band]++
			if retained {
				rows[band] = row
			}
		}
		return counts
	}
	retained := count(&v.history, v.oldest, v.retained, true)
	pending := count(&v.pending, v.first, v.count, false)
	// Never silently switch the target as the clock advances.
	if v.agePick > 0 && rows[v.agePick-1] != v.ageRows[v.agePick-1] {
		v.agePick = 0
	}
	v.ageRows = rows
	var b strings.Builder
	b.WriteString("Receipt ages | m/Esc Back | h Health g Gaps o Stats\n")
	fmt.Fprintf(&b, "Drawn at %s UTC | Current filter\n[ ] Pick age   Enter Last retained row\n", healthTime(now, now))
	const format = "%-18s %9v %9v\n"
	fmt.Fprintf(&b, format, "Local receipt age", "Retained", "Pending")
	for i, label := range [...]string{"Under 1m", "1m to <5m", "5m to <1h", "1h to <24h", "24h or more", "Clock conflict"} {
		if v.agePick == i+1 {
			label = "> " + label
		} else if v.agePick != 0 {
			label = "  " + label
		}
		fmt.Fprintf(&b, format, label, retained[i], pending[i])
	}
	b.WriteString("\nAges use whole UTC seconds at each draw.\nFuture or invalid receipts count as clock conflicts.\nEvicted and missed rows are excluded.")
	v.health.SetText(b.String())
}
