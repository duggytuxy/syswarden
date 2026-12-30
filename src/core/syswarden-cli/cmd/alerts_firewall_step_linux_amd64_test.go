package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestFirewallReviewStepsOnlyToConfirmedPendingMatches(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	escape := func() { reviewKey(v, tcell.KeyEscape, 0) }
	enter := func() { reviewKey(v, tcell.KeyEnter, 0) }
	page := func() string { name, _ := v.pages.GetFrontPage(); return name }
	ban, ok := wafTerminalRow(`{"action":"BANNED","jail":"login","ip":"192.0.2.7"}`, alertPhaseLive, now)
	if !ok || !v.startDashboardFeed("FIRE+WAF+BANNED") {
		t.Fatal("missing initial selection")
	}
	deliverHealth(p, now, "matched", "matched", "missing")
	v.receive(ban)
	key('N')
	if page() != "step" || !strings.Contains(v.step.GetText(false), "No pending match") {
		t.Fatal("missing empty preview")
	}
	other := ban
	other.code = "SIMULATED-BAN"
	v.receive(other)
	ban.received = now.Add(5 * time.Second)
	v.receive(ban)
	enter()
	if page() != "step" || v.selected != 1 || v.count != 2 {
		t.Fatal("empty preview silently selected a later arrival")
	}
	key('N')
	key('?')
	escape()
	preview := v.step.GetText(false)
	for _, label := range []string{"Firewall review | Current session row 1", "Target session row 3", "Rows to move 2", "Enter Compare"} {
		if !strings.Contains(preview, label) || strings.Contains(preview, ban.ip) || strings.Contains(preview, ban.context) {
			t.Fatal("wrong preview or premature disclosure", label)
		}
	}
	escape()
	if page() != "health" || !v.showChecks || v.selected != 1 || v.count != 2 {
		t.Fatal("cancel lost the original check")
	}
	key('N')
	v.receive(ban)
	// A later probe can replace the sample during preview.
	deliverHealth(p, now.Add(6*time.Second), "matched", "matched", "mismatch")
	enter()
	if page() != "health" || !v.showChecks || !v.paused || v.selected != 3 || v.retained != 3 || v.count != 1 {
		t.Fatal("step lost the panel or consumed another match")
	}
	for _, width := range []int{60, 80, 120} {
		frame := drawAlertGuide(t, v, p, now.Add(7*time.Second), width, 24)
		for _, label := range []string{"Session row 3", "N Pending", "Check started after receipt", "mismatch"} {
			if !strings.Contains(frame, label) || strings.Contains(frame, ban.ip) {
				t.Fatal("clipped or incorrect comparison", label, frame)
			}
		}
	}
	escape()
	if page() != "feed" || v.selected != 3 {
		t.Fatal("lost the paused feed")
	}
	enter()
	key('a')
	key('v')
	key('N')
	for range alertReviewLimit {
		v.receive(ban)
	}
	enter()
	if page() != "step" || v.missed != 1 || v.selected != 3 || !strings.Contains(v.step.GetText(false), "Buffer changed") {
		t.Fatal("advanced past overflow")
	}
	key('N')
	enter()
	frame := drawAlertGuide(t, v, p, now.Add(6*time.Second+topologyAge), 60, 24)
	if page() != "health" || !strings.Contains(frame, "Session row 5") || !strings.Contains(frame, "Check order unavailable") ||
		!strings.Contains(frame, "stale") || strings.Contains(frame, "mismatch") {
		t.Fatal("step revived an expired check", frame)
	}
	escape()
	if page() != "detail" || !strings.Contains(v.detail.GetText(false), "Session row 5") || v.showAddress || !v.paused {
		t.Fatal("old detail remained behind the new check")
	}
	key('h')
	key('N')
	if page() != "health" || v.showChecks {
		t.Fatal("unrelated summary accepted a firewall step")
	}
}
