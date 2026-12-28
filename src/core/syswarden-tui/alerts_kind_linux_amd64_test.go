package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardWAFKindIsLocalAndConfirmed(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("picker let a key through")
		}
	}
	key(tcell.KeyRune, 'a')
	key(tcell.KeyRight, 0)
	key(tcell.KeyDown, 0)
	key(tcell.KeyRight, 0)
	key(tcell.KeyDown, 0)
	key(tcell.KeyLeft, 0)
	if d.kind != 0 || !d.open || d.confirmed {
		t.Fatal("inherited a choice from another source")
	}
	for i, code := range []string{"DETECTED", "BANNED", "SIMULATED-BAN", "SHADOW-ALERT", "ALLOWED", "COMPLIANCE-OK", "COMPLIANCE-DRIFT", "JSON ERROR"} {
		key(tcell.KeyRight, 0)
		if d.kind != i+1 || d.confirmed {
			t.Fatal("selection moved or confirmed unexpectedly")
		}
		for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}} {
			out := drawDashboardAlerts(t, d, size[0], size[1])
			for _, text := range []string{"READ ONLY", "> WAF", "Left/Right Report kind", code, "Enter Start", "Esc Cancel", "No replay"} {
				if !strings.Contains(out, text) {
					t.Fatalf("missing %q at width %d", text, size[0])
				}
			}
		}
		confirmed := d
		confirmed.key(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), true, false)
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		defer write.Close()
		if !confirmed.confirmed || confirmed.finish(write, false) || !confirmed.finish(write, true) || write.Close() != nil {
			t.Fatal("confirmation failed or escaped local scope")
		}
		body, err := io.ReadAll(read)
		if err != nil || string(body) != "syswarden.alerts.v1 WAF+"+code+"\n" {
			t.Fatal("unexpected message")
		}
	}
	key(tcell.KeyRight, 0)
	if d.kind != len(dashboardWAFKinds)-1 {
		t.Fatal("picker wrapped past its last kind")
	}
	key(tcell.KeyUp, 0)
	key(tcell.KeyDown, 0)
	if d.kind != 0 {
		t.Fatal("left a hidden kind when changing source")
	}
	key(tcell.KeyRight, 0)
	key(tcell.KeyEscape, 0)
	if d != (dashboardAlerts{}) {
		t.Fatal("canceled choice persisted")
	}
}
