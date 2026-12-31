package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func TestAlertAfterBanSelectsTheLatestRetainedReportForThatAddress(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for _, code := range []string{"ALLOWED", "DETECTED"} {
		t.Run(code, func(t *testing.T) {
			v, p := newAlertReview(), newTopologyPanel()
			key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
			add := func(action, service, ip string) {
				t.Helper()
				item, ok := wafTerminalRow(`{"action":"`+action+`","ip":"`+ip+`","jail":"`+service+`","payload":"hidden"}`, alertPhaseLive, now)
				if !ok {
					t.Fatal("invalid receipt")
				}
				v.receive(item)
			}
			const ip = "2001:db8::7"
			const service = "login"
			for _, bad := range []string{"BANS+ALL+SIMULATED-BAN", "BANS+ALL+DETECTED+ALLOWED", "BANS+WAF+" + code} {
				if v.startDashboardFeed(bad) {
					t.Fatal("invalid handoff")
				}
			}
			add("BANNED", service, ip)
			if !v.startDashboardFeed("BANS+ALL+" + code) {
				t.Fatal("missing handoff")
			}
			add(code, service, ip)
			add("BANNED", service, ip)
			add("BANNED", "other", ip)
			add(code, service, ip)
			add("BANNED", "", ip)
			add(code, "", ip)
			add("BANNED", service, ip)
			add(code, "Login", ip)
			add("SIMULATED-BAN", service, ip)
			add("SHADOW-ALERT", service, ip)
			add("BANNED", service, "2001:db8::9")
			if v.paused || v.afterBan.code != code || v.filter != "" {
				t.Fatal("matched an earlier or different service")
			}
			key('?')
			add(code, service, "2001:0db8::7")
			for range alertReviewLimit + 1 {
				add(code, service, ip)
			}
			if page, _ := v.pages.GetFrontPage(); page != "help" || !v.paused || v.afterBan.code != "" || v.selected != 13 || v.missed != 1 {
				t.Fatal("lost help, trigger or pending overflow")
			}
			reviewKey(v, tcell.KeyEscape, 0)
			for _, width := range []int{60, 80, 120} {
				frame := drawAlertGuide(t, v, p, now, width, 24)
				for _, term := range []string{"Session row 8", code + " row 13", "t Inspect later receipt", "Session gaps", "Enter Review"} {
					if !strings.Contains(frame, term) || strings.Contains(frame, "db8") || strings.Contains(frame, "hidden") {
						t.Fatal("wrong ban list", term, frame)
					}
				}
			}
			key('t')
			for _, width := range []int{60, 80, 120, 60} {
				frame := drawAlertGuide(t, v, p, now, width, 24)
				if !v.showBanReview || v.selected != 13 || !strings.Contains(frame, "Session row 8") || !strings.Contains(frame, "Session gaps") ||
					!strings.Contains(frame, "r History") || !strings.Contains(frame, "Receipt order only") {
					t.Fatal("lost review after resize", frame)
				}
			}
			key('<')
			if v.selected != 8 || v.count != alertReviewLimit {
				t.Fatal("lost earlier ban or pending rows")
			}
			key('p')
			key('A')
			key('D')
			add("BANNED", service, ip)
			for range alertReviewLimit {
				add("ALLOWED", service, ip)
			}
			add("DETECTED", service, ip)
			if v.paused || v.afterBan.code != "DETECTED" {
				t.Fatal("matched an evicted report")
			}
			key('D')
			key('A')
			key('f')
			key('D')
			if v.afterBan.code != "" {
				t.Fatal("watch survived an incompatible source")
			}
		})
	}
}

func TestAlertAfterBanReplacesTheSameCodeInAnExistingFrame(t *testing.T) {
	v := newAlertReview()
	if !v.startDashboardFeed("BOTH+ALL+ALLOWED") {
		t.Fatal("missing comparison watch")
	}
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(60, 24)
	frame := alertFrame(v, newTopologyPanel(), tview.NewTextView(), tview.NewTextView())
	frame.SetRect(0, 0, 60, 24)
	frame.Draw(screen)
	if !strings.Contains(alertScreenText(screen), "WAF watch ALLOWED") {
		t.Fatal("missing initial watch")
	}
	reviewKey(v, tcell.KeyRune, 'A')
	frame.Draw(screen)
	if got := alertScreenText(screen); !strings.Contains(got, "BANNED then ALLOWED") || strings.Contains(got, "B Cancel") {
		t.Fatal("stale comparison shortcuts")
	}
}
