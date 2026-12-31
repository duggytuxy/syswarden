package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardBanListRequiresLocalConfirmationAndBothSources(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("key escaped picker")
		}
	}
	press := func(ch rune) { key(tcell.KeyRune, ch) }
	press('a')
	for _, other := range "BPRVWfL" {
		press('L')
		if !d.openBans || d.source != 0 {
			t.Fatal("ban choice lost")
		}
		press(other)
		if d.openBans {
			t.Fatal("competing choice retained the watch")
		}
		if other == 'f' {
			press('L')
			if d.openBans {
				t.Fatal("single-source watch")
			}
			key(tcell.KeyUp, 0)
		}
	}
	press('B')
	key(tcell.KeyRight, 0)
	press('L')
	if d.openOverlap || d.pairKind != 0 {
		t.Fatal("inherited comparison")
	}
	for _, width := range []int{60, 80, 120} {
		panel := strings.Join(strings.Fields(drawDashboardAlerts(t, d, width, 24)), " ")
		if !strings.Contains(panel, "List on first WAF ban ON") || !strings.Contains(panel, "Enter Start") {
			t.Fatal(panel)
		}
		press('?')
		key(tcell.KeyEnter, 0)
		panel = drawDashboardAlerts(t, d, width, 24)
		for _, label := range []string{"WAF BANNED", "No evidence is exported.", "cannot verify enforcement", "{ } Same service", "q Exit"} {
			if d.confirmed || !strings.Contains(panel, label) {
				t.Fatal("missing review", label, panel)
			}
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
	bad.openGroup = true
	if d.finish(write, false) || bad.finish(write, true) || !d.finish(write, true) || write.Close() != nil {
		t.Fatal("wrong selection or channel")
	}
	got, err := io.ReadAll(read)
	if err != nil || string(got) != "syswarden.alerts.v1 BANS+ALL\n" {
		t.Fatal("unexpected message")
	}
}
