package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestOverlapWatchKeepsBothSourcesAndMatchesOnlyTheChosenKind(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	kernel, ok := kernelTerminalRow("[SYSWARDEN-DROP] SRC=2001:db8::7 DPT=443 PROTO=TCP", alertPhaseLive, now)
	ban, parsed := wafTerminalRow(`{"action":"BANNED","ip":"2001:0db8::7","jail":"login","payload":"private"}`, alertPhaseLive, now)
	simulation := ban
	simulation.code = "SIMULATED-BAN"
	if !ok || !parsed || kernel.ip != ban.ip || kernel.ip == "unavailable" {
		t.Fatal("invalid fixture")
	}
	for _, kernelFirst := range []bool{false, true} {
		v, p := newAlertReview(), newTopologyPanel()
		key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
		first, last := ban, kernel
		if kernelFirst {
			first, last = kernel, ban
			key('B')
			key(']')
			v.receive(kernel)
			key(']')
			v.receive(ban)
			if v.paused || v.repeatFrom != 2 {
				t.Fatal("changing the trigger reused a prior observation")
			}
			// Start a fresh watch with the same code.
			key('[')
			key(']')
		} else if !v.startDashboardFeed("BOTH+ALL+BANNED") {
			t.Fatal("missing dashboard watch")
		}
		v.receive(first)
		wanted := v.seen
		v.receive(simulation)
		other := last
		other.ip = "2001:db8::8"
		v.receive(other)
		if v.paused || v.kind != 0 || v.table.GetRowCount() != v.retained+1 {
			t.Fatal("wrong trigger or hidden rows")
		}
		frame := drawAlertGuide(t, v, p, now, 60, 24)
		for _, label := range []string{"WAIT BOTH", "[ ] WAF watch BANNED", "B Cancel", "Ctrl+C Exit"} {
			if !strings.Contains(frame, label) {
				t.Fatal("missing watch shortcut", label, frame)
			}
		}
		key('?')
		v.receive(last)
		v.receive(simulation)
		reviewKey(v, tcell.KeyEscape, 0)
		if !v.paused || !v.showOverlap || v.waitBoth || v.count != 1 || v.repeatFrom != 0 {
			t.Fatal("help or pending receipts displaced the comparison")
		}
		for _, width := range []int{60, 80, 120} {
			frame = drawAlertGuide(t, v, p, now, width, 24)
			for _, label := range []string{"Watch matched BANNED", "WAF ban report", "Kernel observation", "common incident or block"} {
				if !strings.Contains(frame, label) || strings.Contains(frame, "db8") || strings.Contains(frame, "WAF simulation") || strings.Contains(frame, "login") {
					t.Fatal("wrong or overexposed comparison", frame)
				}
			}
		}
		reviewKey(v, tcell.KeyLeft, 0)
		reviewKey(v, tcell.KeyEnter, 0)
		if v.selected != wanted {
			t.Fatal("a newer receipt of the wrong kind stole focus")
		}
		key('p')
		key('B')
		if !v.waitBoth || v.pairWAF != "" || v.count != 0 {
			t.Fatal("watch choice leaked into the next request")
		}
		key(']')
		key('f')
		if v.waitBoth || v.pairWAF != "" {
			t.Fatal("changed filter kept the old watch")
		}
	}
}

func TestOverlapWatchAcceptsOneRecognizedAction(t *testing.T) {
	check := func(code string, valid bool) {
		t.Helper()
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		defer write.Close()
		choice := "BOTH+ALL+" + code
		if _, err := write.WriteString("syswarden.alerts.v1 " + choice + "\n"); err != nil || write.Close() != nil {
			t.Fatal("pipe write failed")
		}
		wire, err := dashboardSelection(read)
		v := newAlertReview()
		if (err == nil) != valid || (wire == choice) != valid || v.startDashboardFeed(choice) != valid || v.waitBoth != valid || valid && (v.pairWAF != code || v.filter != "" || v.kind != 0) {
			t.Fatal("unexpected watch selection", code)
		}
	}
	v, panel := newAlertReview(), newTopologyPanel()
	reviewKey(v, tcell.KeyRune, 'B')
	for _, code := range []string{"Any known action", "DETECTED", "BANNED", "SIMULATED-BAN", "SHADOW-ALERT", "ALLOWED", "COMPLIANCE-OK", "COMPLIANCE-DRIFT"} {
		if code != "Any known action" {
			check(code, true)
			reviewKey(v, tcell.KeyRune, ']')
		}
		frame := drawAlertGuide(t, v, panel, time.Unix(1800000000, 0).UTC(), 60, 24)
		if !strings.Contains(frame, "[ ] WAF watch "+code) || !strings.Contains(frame, "Ctrl+C Exit") {
			t.Fatal("wrong trigger or clipped exit shortcut", frame)
		}
	}
	for _, code := range []string{"", "detected", "UNKNOWN", "OBSERVATION", "WAF+BANNED", "JSON ERROR", "BANNED+ALL", "DETECTED\nextra", "COMPLIANCE-DRIFT\nextra"} {
		check(code, false)
	}
}
