package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardAfterBanReviewsTheExactLocalTrigger(t *testing.T) {
	for _, code := range []string{"ALLOWED", "DETECTED"} {
		t.Run(code, func(t *testing.T) {
			var d dashboardAlerts
			key := func(k tcell.Key, ch rune) {
				t.Helper()
				if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
					t.Fatal("key escaped picker")
				}
			}
			press := func(ch rune) { key(tcell.KeyRune, ch) }
			press('a')
			press('L')
			key(tcell.KeyEnd, 0)
			press('B')
			if d.banTrigger != 0 || d.openBans {
				t.Fatal("competing choice retained a trigger")
			}
			press('L')
			key(tcell.KeyRight, 0)
			press('f')
			if d.openBans || d.banTrigger != 0 {
				t.Fatal("source change retained an incompatible trigger")
			}
			key(tcell.KeyUp, 0)
			press('L')
			key(tcell.KeyEnd, 0)
			if code == "ALLOWED" {
				key(tcell.KeyLeft, 0)
			}
			for _, width := range []int{60, 80, 120} {
				panel := drawDashboardAlerts(t, d, width, 24)
				if !strings.Contains(panel, "WAF BANNED then "+code) || !strings.Contains(panel, "Same IP and service") || !strings.Contains(panel, "q Exit") {
					t.Fatal("missing trigger", panel)
				}
				press('?')
				key(tcell.KeyHome, 0)
				key(tcell.KeyEnter, 0)
				panel = drawDashboardAlerts(t, d, width, 24)
				if d.confirmed || !strings.Contains(panel, "WAF BANNED then "+code) || !strings.Contains(panel, "t Inspect later receipt") || !strings.Contains(panel, "q Exit") {
					t.Fatal("review changed the selection", panel)
				}
				key(tcell.KeyEscape, 0)
			}
			key(tcell.KeyEnter, 0)
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			bad := d
			bad.banTrigger = len(dashboardBanTriggers)
			if bad.finish(write, true) || d.finish(write, false) || !d.finish(write, true) || write.Close() != nil {
				t.Fatal("wrong delivery")
			}
			got, err := io.ReadAll(read)
			if err != nil || string(got) != "syswarden.alerts.v1 BANS+ALL+"+code+"\n" {
				t.Fatal("unconfirmed or extra data")
			}
		})
	}
}
