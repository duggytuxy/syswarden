package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestLivePauseTakesOnlyNextMatchingReceipt(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	selection := func(choice string, want bool) *alertReview {
		t.Helper()
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		defer write.Close()
		if _, err := write.WriteString("syswarden.alerts.v1 " + choice + "\n"); err != nil || write.Close() != nil {
			t.Fatal("synthetic selection write failed")
		}
		message, err := dashboardSelection(read)
		v := newAlertReview()
		if want {
			if err != nil || message != choice || !v.startDashboardFeed(message) || !v.dashboard || !v.pauseNext || v.paused {
				t.Fatal("lost the initial pause", choice)
			}
		} else if err == nil || message != "" || v.startDashboardFeed(choice) || v.dashboard || v.pauseNext {
			t.Fatal("accepted an unsupported choice", choice)
		}
		return v
	}
	for _, invalid := range []string{"NEXT+", "NEXT+NEXT+ALL", "NEXT+PEER", "next+WAF", "NEXT+WAF+UNKNOWN",
		"NEXT+WAF+BANNED+IP", "NEXT+KERNEL+BANNED", "NEXT+WAF+COMPLIANCE-DRIFT\n" + strings.Repeat("x", 64)} {
		selection(invalid, false)
	}
	for _, mode := range []string{"ALL", "KERNEL", "WAF", "WAF+COMPLIANCE-DRIFT", "WAF+JSON ERROR"} {
		selection("NEXT+"+mode, true)
	}
	ban, valid := wafTerminalRow(`{"action":"BANNED","ip":"192.0.2.7","jail":"WEB-SCAN","payload":"private"}`, alertPhaseLive, now)
	if !valid || !ban.reportedBan() {
		t.Fatal("synthetic ban unavailable")
	}
	v := selection("NEXT+WAF+BANNED", true)
	panel := newTopologyPanel()
	deliverHealth(panel, now, "matched", "matched", "mismatch")
	for _, raw := range []string{`{"action":"BANNED"}`, `{"action":"SIMULATED-BAN","ip":"192.0.2.7"}`,
		`{"action":"BANNED","action":"DETECTED","ip":"192.0.2.7"}`, `{"action":"SHADOW-ALERT"}`, `{`} {
		item, _ := wafTerminalRow(raw, alertPhaseLive, now)
		v.receive(item)
	}
	if v.paused || v.marker != nil || !strings.Contains(v.status.GetText(false), "PAUSE NEXT") {
		t.Fatal("ambiguous receipt caused a pause")
	}
	// No draw between deliveries, as in a single queued batch.
	for range alertReviewLimit + 2 {
		v.receive(ban)
	}
	checkAlertSelection(t, v, "WAF", 1, 6)
	if !v.paused || v.pauseNext || v.count != alertReviewLimit || v.missed != 1 {
		t.Fatal("wrong pause or pending counts")
	}
	reviewKey(v, tcell.KeyEnter, 0)
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}} {
		screen := drawAlertGuide(t, v, panel, now, size[0], size[1])
		for _, label := range []string{"PAUSED", "WAF+BANNED", "Session row 6", "WAF reported a ban", "Enforcement and current state: unverified", "NFT FORWARD: mismatch"} {
			if !strings.Contains(screen, label) || strings.Contains(screen, "private") {
				t.Fatal("missing or unsafe detail", label, screen)
			}
		}
	}
	reviewKey(v, tcell.KeyRune, 'v')
	v.renderHealth(panel, now.Add(topologyAge))
	if !strings.Contains(v.health.GetText(false), "stale") || strings.Contains(v.health.GetText(false), "mismatch") {
		t.Fatal("pause kept old structure results")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyRune, 'P')
	if !v.paused || v.pauseNext {
		t.Fatal("arming while paused resumed collection")
	}
	reviewKey(v, tcell.KeyRune, 'p')
	v.receive(ban)
	checkAlertSelection(t, v, "WAF", alertReviewLimit, v.seen)
	if v.paused || v.pauseNext || v.count != 0 || v.missed != 1 || v.evicted != 7 {
		t.Fatal("resume rearmed or lost session counts")
	}

	// The direct viewer also supports exact context and address filters.
	v = newAlertReview()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	v.receive(ban)
	key('b')
	key('s')
	key('i')
	key('P')
	for _, changed := range []string{"other address", "other service"} {
		other := ban
		if changed == "other address" {
			other.ip = "192.0.2.8"
		} else {
			other.contextKey = "WAF OTHER"
		}
		v.receive(other)
	}
	if v.paused || !v.pauseNext {
		t.Fatal("old rows or nonmatching fields triggered a pause")
	}
	key('/')
	reviewKey(v, tcell.KeyEscape, 0)
	v.receive(ban)
	checkAlertSelection(t, v, "WAF", 2, 4)
	if !v.paused || v.pauseNext {
		t.Fatal("canceled choice changed the pause")
	}
	key('p')
	key('P')
	key('c')
	v.receive(ban)
	if v.paused || v.pauseNext {
		t.Fatal("changed filters retained the pause")
	}
	key('P')
	key('P')
	v.receive(ban)
	if v.paused || v.pauseNext {
		t.Fatal("explicit cancellation failed")
	}
	key('P')
	reviewKey(v, tcell.KeyHome, 0)
	if !v.paused || v.pauseNext {
		t.Fatal("manual review retained a hidden pause")
	}
}
