package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardComparesReceiptsInTheConfirmedOrder(t *testing.T) {
	for i, choice := range []string{"BOTH+ALL", "K2W+ALL", "W2K+ALL"} {
		t.Run(choice, func(t *testing.T) {
			var d dashboardAlerts
			key := func(k tcell.Key, ch rune) {
				t.Helper()
				if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
					t.Fatal("shortcut escaped the local picker")
				}
			}
			press := func(ch rune) { key(tcell.KeyRune, ch) }
			move := func(k tcell.Key) { key(k, 0) }
			press('a')
			press('B')
			move(tcell.KeyTab)
			press('L')
			if d.pairOrder != 0 {
				t.Fatal("ban choice kept a comparison")
			}
			press('B')
			move(tcell.KeyTab)
			move(tcell.KeyDown)
			if d.pairOrder != 0 || d.openOverlap {
				t.Fatal("source change kept a comparison")
			}
			move(tcell.KeyUp)
			press('B')
			move(tcell.KeyEnd)
			for range i + 3 {
				move(tcell.KeyTab)
			}
			label := []string{"Either source first", "Kernel then WAF", "WAF then kernel"}[i]
			for _, w := range []int{60, 80, 120} {
				for _, review := range []bool{false, true} {
					if review {
						press('?')
						move(tcell.KeyTab)
						move(tcell.KeyEnter)
					}
					screen := drawDashboardAlerts(t, d, w, 24)
					if d.confirmed || !strings.Contains(screen, label) || !strings.Contains(screen, "COMPLIANCE-DRIFT") || !strings.Contains(screen, "q Exit") {
						t.Fatal("wrong receipt order or clipped choices", screen)
					}
					if review {
						move(tcell.KeyEscape)
					}
				}
			}
			move(tcell.KeyEnter)
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			bad := d
			bad.pairOrder = len(dashboardPairOrders)
			if d.finish(write, false) || bad.finish(write, true) || !d.finish(write, true) || write.Close() != nil {
				t.Fatal("wrong confirmation boundary")
			}
			got, err := io.ReadAll(read)
			if err != nil || string(got) != "syswarden.alerts.v1 "+choice+"+COMPLIANCE-DRIFT\n" {
				t.Fatal("incorrect local selection")
			}
		})
	}
}
