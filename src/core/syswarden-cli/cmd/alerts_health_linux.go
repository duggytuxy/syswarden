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
	if at.IsZero() {
		return "none"
	}
	if at.UTC().Year() < 1970 || at.UTC().Year() > 9999 || at.UTC().After(now.UTC()) {
		return "clock conflict"
	}
	return at.UTC().Format(time.DateTime)
}

// Evaluate the source and topology clocks on the same draw. This page
// neither starts another probe nor infers a heartbeat from a quiet stream.
func (v *alertReview) renderHealth(p *topologyPanel, now time.Time) {
	if page, _ := v.pages.GetFrontPage(); page != "health" {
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
	v.health.SetText(fmt.Sprintf("Health | Drawn (UTC) %s | h/Esc Back\n"+
		"Last accepted receipts (UTC, all filters). No heartbeat.\n"+
		"KERNEL %s | WAF %s\n"+
		"NFT check start (UTC) %s | %s limit\n"+
		"Past changes (UTC when noticed), newest %d per path\n"+
		"%s\n%s\nHistory cannot verify packet delivery or blocking.",
		healthTime(now, now), healthTime(v.lastKernel, now), healthTime(v.lastWAF, now),
		check, topologyAge, len(p.localHistory),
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
		"Missed rows left the pending buffer before resume.\n"+
		"Evicted rows aged out of the retained window.\n"+
		"Counts include JSON errors. Upstream loss is unknown.",
		"", "KERNEL", "WAF",
		retained.line, pending.line, retained.unique, pending.unique, retained.missing, pending.missing,
		retained.shared, pending.shared,
		"", "KERNEL", "WAF",
		"Missed", v.missedBy.kernel, v.missedBy.waf,
		"Evicted", v.evictedBy.kernel, v.evictedBy.waf))
}
