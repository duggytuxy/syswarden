package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestOrderedOverlapBrowsesOnlyTheNewMatchingReceipts(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	kernel, ok := kernelTerminalRow("[SYSWARDEN-DROP] SRC=2001:db8::7 DPT=443 PROTO=TCP", alertPhaseLive, now)
	waf, parsed := wafTerminalRow(`{"action":"BANNED","ip":"2001:0db8::7","jail":"login","payload":"private"}`, alertPhaseLive, now.Add(time.Second))
	if !ok || !parsed || waf.ip != kernel.ip || waf.ip == "unavailable" {
		t.Fatal("bad fixture")
	}
	for _, choice := range []string{"K2W+ALL", "W2K+ALL"} {
		t.Run(choice, func(t *testing.T) {
			v, p := newAlertReview(), newTopologyPanel()
			first, last, label := kernel, waf, "Kernel then WAF"
			if choice == "W2K+ALL" {
				first, last, label = waf, kernel, "WAF then kernel"
			}
			move := func(k tcell.Key) { reviewKey(v, k, 0) }
			press := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
			v.receive(first)
			if !v.startDashboardFeed(choice + "+BANNED") {
				t.Fatal("missing comparison")
			}
			v.receive(last)
			v.receive(first)
			v.receive(first)
			simulation := waf
			simulation.code = "SIMULATED-BAN"
			v.receive(simulation)
			if v.paused || !v.waitBoth || v.retained != 5 {
				t.Fatal("wrong order or code stopped collection")
			}
			for _, width := range []int{60, 80, 120} {
				frame := drawAlertGuide(t, v, p, now, width, 24)
				if !strings.Contains(frame, label) || !strings.Contains(frame, "WAF watch BANNED") {
					t.Fatal("missing watch", frame)
				}
			}
			press('?')
			v.receive(last)
			for range alertReviewLimit + 1 {
				v.receive(first)
			}
			move(tcell.KeyEscape)
			for _, key := range []tcell.Key{tcell.KeyUp, tcell.KeyDown, tcell.KeyEnd, tcell.KeyHome, tcell.KeyUp} {
				move(key)
			}
			for _, width := range []int{60, 80, 120, 60} {
				frame := drawAlertGuide(t, v, p, now, width, 24)
				for _, want := range []string{label, "Earlier match 1 of 2", "> Session row 3", "Session row 6", "Session gaps", "Enter Inspect", "Esc Feed", "p Resume"} {
					if !strings.Contains(frame, want) || strings.Contains(frame, "db8") || strings.Contains(frame, "login") || strings.Contains(frame, "private") {
						t.Fatal("wrong comparison", want, frame)
					}
				}
			}
			if v.selected != 6 || v.count != alertReviewLimit || v.missed != 1 {
				t.Fatal("preview moved the feed")
			}
			move(tcell.KeyEnter)
			if v.selected != 3 || !v.paused || v.count != alertReviewLimit {
				t.Fatal("wrong receipt after inspection")
			}
			press('p')
			press('B')
			v.receive(kernel)
			move(tcell.KeyTab)
			v.receive(waf)
			v.receive(kernel)
			if v.paused || v.pairOrder != 1 {
				t.Fatal("old receipts completed a changed watch")
			}
			v.receive(waf)
			if !v.paused || !v.showOverlap {
				t.Fatal("ordered watch did not fire")
			}
			move(tcell.KeyEscape)
			press('B')
			if !strings.Contains(drawAlertGuide(t, v, p, now, 60, 24), "Earlier match") || v.pairFrom != 0 || v.pairOrder != 0 {
				t.Fatal("manual comparison retained the watch")
			}
		})
	}
}

func TestOrderedOverlapHandoffAcceptsOneClosedChoice(t *testing.T) {
	for _, choice := range []string{"K2W+ALL+COMPLIANCE-DRIFT", "W2K+ALL", "W2K+ALL+JSON ERROR", "K2W+ALL+", "K2W+ALL+DETECTED+ALLOWED", "W2K+ALL+ALLOWED\nextra", "K2W+WAF", "NEXT+K2W+ALL"} {
		t.Run(choice, func(t *testing.T) {
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			if _, err = write.WriteString("syswarden.alerts.v1 " + choice + "\n"); err != nil || write.Close() != nil {
				t.Fatal("pipe write")
			}
			got, err := dashboardSelection(read)
			want := choice == "K2W+ALL+COMPLIANCE-DRIFT" || choice == "W2K+ALL"
			if (err == nil) != want || (got == choice) != want || newAlertReview().startDashboardFeed(choice) != want {
				t.Fatal("wrong pipe admission")
			}
		})
	}
}
