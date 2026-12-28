package cmd

import (
	"fmt"
	"strings"
	"time"
)

// Inspect the same probe that supplied the status lines. Reapply both
// clocks on every draw, including while the event selection is frozen.
func (v *alertReview) renderChecks(p *topologyPanel, now time.Time) {
	r := p.sample
	local := p.statusAt(now)
	input, ingress := r.Input, r.Ingress
	capture, generation, age := "unavailable", "unavailable", "unavailable"
	if r.CapturedUnixMS > 0 {
		capture = healthTime(time.UnixMilli(r.CapturedUnixMS), now)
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
	b.WriteString("Firewall structure | v/Esc Back | h Changes\n")
	fmt.Fprintf(&b, "Check started (UTC) %s\nAge %s | Limit %s | Generation %s\n\n", capture, age, topologyAge, generation)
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
	b.WriteString("\nKeep evidence and check ownership before repair.\nPreserve shared rules, active claims and expiry.\nA match cannot verify a ban or packet delivery.")
	v.health.SetText(b.String())
}
