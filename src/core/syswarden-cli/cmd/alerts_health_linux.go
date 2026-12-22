//go:build linux

package cmd

import (
	"fmt"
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
