package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardReviewPinsThePendingFeedChoice(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("picker let a key through")
		}
	}
	key(tcell.KeyRune, 'a')
	key(tcell.KeyRune, '?')
	for _, source := range []string{"ALL", "KERNEL"} {
		screen := strings.Join(strings.Fields(drawDashboardAlerts(t, d, 80, 24)), " ")
		if !strings.Contains(screen, "Source "+source) || !strings.Contains(screen, "Follow new matches") ||
			strings.Contains(screen, "Exact code") {
			t.Fatal("wrong preview for source", source)
		}
		key(tcell.KeyRune, '?')
		key(tcell.KeyRune, 'f')
		key(tcell.KeyRune, '?')
	}
	key(tcell.KeyEscape, 0)
	key(tcell.KeyRight, 0)
	key(tcell.KeyRight, 0)
	key(tcell.KeyRune, 'P')
	choice := d
	key(tcell.KeyRune, '?')
	key(tcell.KeyLeft, 0)
	key(tcell.KeyRune, 'f')
	key(tcell.KeyRune, 'P')
	key(tcell.KeyEnter, 0)
	if !d.reviewing || d.confirmed {
		t.Fatal("preview accepted confirmation")
	}
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}} {
		screen := strings.Join(strings.Fields(drawDashboardAlerts(t, d, size[0], size[1])), " ")
		for _, label := range []string{"No collection yet", "Source WAF", "Report WAF ban report", "Exact code BANNED",
			"Pause once", "N Preview next pending match", "Esc Back to selection", "q Exit"} {
			if !strings.Contains(screen, label) {
				t.Fatal("missing review text", label, screen)
			}
		}
	}
	remote, exited := d, d
	if !remote.key(tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone), false, false) || remote != (dashboardAlerts{}) ||
		!exited.quit(tcell.NewEventKey(tcell.KeyRune, 'q', tcell.ModNone)) || exited != (dashboardAlerts{}) {
		t.Fatal("leaving the local dashboard retained a selection")
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	if !d.finish(write, true) {
		t.Fatal("preview required a handoff")
	}
	key(tcell.KeyEscape, 0)
	if d != choice {
		t.Fatal("preview altered the initial selection")
	}
	key(tcell.KeyEnter, 0)
	if !d.finish(write, true) || write.Close() != nil {
		t.Fatal("confirmation failed")
	}
	got, err := io.ReadAll(read)
	if err != nil || string(got) != "syswarden.alerts.v1 NEXT+WAF+BANNED\n" {
		t.Fatal("handoff did not contain exactly the confirmed choice")
	}
}
