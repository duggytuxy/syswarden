package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardConfirmsOnlyTheSelectedWAFTrigger(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("key escaped picker")
		}
	}
	press := func(ch rune) { key(tcell.KeyRune, ch) }
	move := func(k tcell.Key) { key(k, 0) }
	press('a')
	press('B')
	move(tcell.KeyEnd)
	move(tcell.KeyRight)
	if d.kind != 0 || dashboardWAFKinds[d.pairKind].code != "COMPLIANCE-DRIFT" {
		t.Fatal("decoding error offered as a trigger")
	}
	press('f')
	press('f')
	press('f')
	if d.pairKind != 0 || d.kind != 0 || d.openOverlap {
		t.Fatal("watch leaked across source changes")
	}
	for _, other := range "BPRVW" {
		press('B')
		move(tcell.KeyRight)
		press(other)
		if d.openOverlap || d.pairKind != 0 {
			t.Fatal("competing choice kept the trigger")
		}
	}
	press('B')
	move(tcell.KeyHome)
	for i, kind := range dashboardWAFKinds[1 : len(dashboardWAFKinds)-1] {
		move(tcell.KeyRight)
		if d.pairKind != i+1 || d.kind != 0 || d.source != 0 {
			t.Fatal("trigger changed the feed")
		}
		for _, width := range []int{60, 80, 120} {
			frame := drawDashboardAlerts(t, d, width, 24)
			for _, label := range []string{"Left/Right WAF trigger", kind.label, kind.code, "Enter Start", "q Exit"} {
				if !strings.Contains(frame, label) {
					t.Fatal("clipped choice", label, frame)
				}
			}
		}
		before := d
		press('?')
		move(tcell.KeyEnter)
		move(tcell.KeyHome)
		frame := drawDashboardAlerts(t, d, 60, 24)
		for _, label := range []string{kind.label, kind.code, "Other reports stay visible", "cannot verify enforcement", "q Exit"} {
			if !strings.Contains(frame, label) {
				t.Fatal("clipped review", label, frame)
			}
		}
		move(tcell.KeyEscape)
		if d != before {
			t.Fatal("review changed the selection")
		}
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	move(tcell.KeyEnter)
	if d.finish(write, false) {
		t.Fatal("remote handoff")
	}
	for _, value := range []int{-1, len(dashboardWAFKinds) - 1, len(dashboardWAFKinds)} {
		bad := d
		bad.pairKind = value
		if bad.finish(write, true) {
			t.Fatal("accepted invalid kind")
		}
	}
	if !d.finish(write, true) || write.Close() != nil {
		t.Fatal("missing choice")
	}
	got, err := io.ReadAll(read)
	if err != nil || string(got) != "syswarden.alerts.v1 BOTH+ALL+COMPLIANCE-DRIFT\n" {
		t.Fatal("unexpected selection")
	}
}
