package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestFirewallWatchComparesOnlyTheSelectedReceipt(t *testing.T) {
	v, p := newAlertReview(), newTopologyPanel()
	start := time.Unix(1800000000, 0).UTC()
	at := start.Add(1234*time.Millisecond + time.Microsecond)
	deliverHealth(p, start, "matched", "matched", "mismatch")
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	escape := func() { reviewKey(v, tcell.KeyEscape, 0) }
	page := func() string { name, _ := v.pages.GetFrontPage(); return name }
	ban, ok := wafTerminalRow(`{"action":"BANNED","ip":"192.0.2.7","jail":"login","timestamp":"2020-01-01T12:00:00Z"}`, alertPhaseLive, at)
	if !ok {
		t.Fatal("missing fixture")
	}
	v.receive(ban)
	for _, ch := range "bisWV" {
		key(ch)
	}
	for _, field := range []string{"kind", "address", "context"} {
		other := ban
		switch field {
		case "kind":
			other.code = "SIMULATED-BAN"
		case "address":
			other.ip = "192.0.2.8"
		case "context":
			other.contextKey = "WAF Login"
		}
		v.receive(other)
	}
	if v.paused || !strings.Contains(v.status.GetText(false), "WAIT CHECK") || v.repeatFrom != 0 {
		t.Fatal("wrong alert opened the firewall check")
	}
	key('?')
	v.receive(ban)
	if page() != "help" || !v.paused || v.openOnNext || v.pauseNext {
		t.Fatal("arrival interrupted help or retained a watch")
	}
	if !strings.Contains(drawAlertGuide(t, v, p, at, 60, 24), "V Firewall on next") {
		t.Fatal("missing shortcut")
	}
	escape()
	for range alertReviewLimit + 1 {
		later := ban
		later.received = at.Add(15 * time.Second)
		v.receive(later)
	}
	if page() != "health" || !v.showChecks || v.selected != 5 || v.count != alertReviewLimit || v.missed != 1 {
		t.Fatal("wrong receipt or lost pending arrivals")
	}
	check := func(now time.Time, order string) {
		t.Helper()
		for _, width := range []int{60, 80, 120} {
			frame := drawAlertGuide(t, v, p, now, width, 24)
			for _, label := range []string{"Session row 5 | WAF ban report", at.Format(time.DateTime + ".000"), order, "cannot verify a ban"} {
				if !strings.Contains(frame, label) || strings.Contains(frame, ban.ip) || strings.Contains(frame, ban.context) || strings.Contains(frame, "2020-") {
					t.Fatal("wrong or overexposed comparison", label, frame)
				}
			}
		}
	}
	check(at, "Check started before receipt")
	same := at.Add(time.Microsecond)
	deliverHealth(p, same, "matched", "matched", "matched")
	check(same, "same millisecond")
	next := at.Add(time.Second)
	deliverHealth(p, next, "matched", "matched", "missing")
	check(next, "Check started after receipt")
	check(next.Add(topologyAge), "Check order unavailable")
	if text := v.health.GetText(false); !strings.Contains(text, "stale") || strings.Contains(text, "missing") {
		t.Fatal("expired findings carried forward")
	}
	escape()
	if page() != "feed" || v.selected != 5 || !v.paused {
		t.Fatal("lost paused match")
	}
	key('p')
	key('V')
	key('V')
	v.receive(ban)
	key('V')
	key('c')
	v.receive(ban)
	if v.paused || v.openOnNext {
		t.Fatal("canceled watch remained active")
	}
	key('V')
	key('/')
	v.receive(ban)
	if page() != "kinds" || !v.paused || v.openOnNext {
		t.Fatal("watch replaced the kind picker")
	}
	escape()
	if page() != "feed" {
		t.Fatal("unexpected inspection after changing filters")
	}
}

func TestFirewallCheckWithholdsOrderOnMissingOrFutureReceipts(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for _, received := range []time.Time{time.Time{}, now.Add(time.Nanosecond), now} {
		v, p := newAlertReview(), newTopologyPanel()
		if !received.Equal(now) {
			deliverHealth(p, now, "matched", "matched", "matched")
		}
		v.receive(terminalAlert{received: received, source: "KERNEL", code: "OBSERVATION"})
		reviewKey(v, tcell.KeyRune, 'v')
		frame := drawAlertGuide(t, v, p, now, 60, 24)
		if !strings.Contains(frame, "Check order unavailable") || strings.Contains(frame, "same millisecond") {
			t.Fatal("incomplete or conflicting time ordered the check", frame)
		}
	}
}

func TestDashboardFirewallWatchBindsOneFilter(t *testing.T) {
	for _, choice := range []string{"FIRE+ALL", "FIRE+KERNEL", "FIRE+WAF+COMPLIANCE-DRIFT", "FIRE+NEXT+ALL", "VIEW+FIRE+ALL", "FIRE+WAF+BANNED\nextra"} {
		t.Run(choice, func(t *testing.T) {
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			if _, err := write.WriteString("syswarden.alerts.v1 " + choice + "\n"); err != nil || write.Close() != nil {
				t.Fatal("selection write failed")
			}
			wire, err := dashboardSelection(read)
			v := newAlertReview()
			switch choice {
			case "FIRE+ALL", "FIRE+KERNEL", "FIRE+WAF+COMPLIANCE-DRIFT":
				if err != nil || wire != choice || !v.startDashboardFeed(wire) || !v.openOnNext {
					t.Fatal("missing firewall watch")
				}
			default:
				if err == nil || wire != "" || v.startDashboardFeed(choice) || v.dashboard {
					t.Fatal("accepted invalid watch")
				}
				return
			}
			now := time.Unix(1800000000, 0).UTC()
			kernel, _ := kernelTerminalRow("[SYSWARDEN-DROP] SRC=192.0.2.7 DPT=443 PROTO=TCP", alertPhaseLive, now)
			waf, _ := wafTerminalRow(`{"action":"COMPLIANCE-DRIFT"}`, alertPhaseLive, now)
			v.receive(kernel)
			v.receive(waf)
			if page, _ := v.pages.GetFrontPage(); page != "health" || !v.showChecks || !v.paused || v.openOnNext {
				t.Fatal("did not open checks")
			}
			if v.filter == "WAF" {
				checkAlertSelection(t, v, "WAF", 1, 2)
			} else {
				checkAlertSelection(t, v, "KERNEL", 1, 1)
			}
		})
	}
}
