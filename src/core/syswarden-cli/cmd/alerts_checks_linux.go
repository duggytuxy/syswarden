package cmd

import (
	"fmt"
	"strings"
	"time"
)

// Compare the local receipt and probe start at their shared precision.
// The source event clock and any later pending rows are independent.
func (v *alertReview) receiptCheck(now time.Time, startMS int64, local string) string {
	if v.marker == nil || !v.paused {
		return ""
	}
	item, ok := v.marker.GetReference().(terminalAlert)
	if !ok || item.number != v.selected || !v.matches(item) {
		return ""
	}
	received, valid := healthTimestamp(item.received, now, time.DateTime+".000")
	order := "Check order unavailable"
	if valid && local != "stale" && local != "unknown" {
		stamp := item.received.UnixMilli()
		switch {
		case startMS < stamp:
			order = "Check started before receipt"
		case startMS > stamp:
			order = "Check started after receipt"
		default:
			order = "Check and receipt in the same millisecond"
		}
	}
	return fmt.Sprintf("Session row %d | %s\nReceived (UTC) %s\n%s\n",
		item.number, reportKinds[item.reportKind()].label, received, order)
}

// Inspect the same probe that supplied the status lines. Reapply both
// clocks on every draw, including while the event selection is frozen.
func (v *alertReview) renderChecks(p *topologyPanel, now time.Time) {
	r := p.sample
	local := p.statusAt(now)
	input, ingress := r.Input, r.Ingress
	capture, generation, age := "unavailable", "unavailable", "unavailable"
	if r.CapturedUnixMS > 0 {
		capture, _ = healthTimestamp(time.UnixMilli(r.CapturedUnixMS), now, time.DateTime+".000")
	}
	switch local {
	case "unknown", "stale":
		input, ingress = local, local
	default:
		generation = fmt.Sprint(r.Generation)
		elapsed := now.Sub(time.UnixMilli(r.CapturedUnixMS))
		for _, start := range []time.Time{p.started, r.began} {
			if !start.IsZero() {
				elapsed = max(elapsed, now.Sub(start))
			}
		}
		age = elapsed.Truncate(time.Second).String()
	}
	var b strings.Builder
	b.WriteString("Firewall structure | v/Esc Back | h Changes | N Pending\n")
	b.WriteString(v.receiptCheck(now, r.CapturedUnixMS, local))
	fmt.Fprintf(&b, "Check started (UTC) %s\nAge %s | Limit %s | Generation %s\n", capture, age, topologyAge, generation)
	b.WriteString("Layer          State       Next check\n")
	layer := func(label, state, inspect string) {
		next := "Request a fresh observation"
		switch state {
		case "missing", "mismatch":
			next = inspect
		case "matched":
			next = "Verify traffic separately"
		}
		fmt.Fprintf(&b, "%-14s %-11s %s\n", label, state, next)
	}
	layer("Input", input, "Check the table and input hook")
	layer("Ingress", ingress, "Check device hooks and drops")
	layer("Forwarding", r.forwardStatus(local), "Check the forwarding chain")
	if p.showDeclared {
		layer("Declared", r.declaredStatus(local), "Compare with approved rules")
	}
	b.WriteString("Keep evidence and check ownership before repair.\nPreserve shared rules, active claims and expiry.\nA match cannot verify a ban or packet delivery.")
	v.health.SetText(b.String())
}
