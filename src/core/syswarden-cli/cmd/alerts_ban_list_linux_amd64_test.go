package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestAlertBanListNavigatesOnlyVisibleReportsWithoutChangingTheFeed(t *testing.T) {
	v, p := newAlertReview(), newTopologyPanel()
	now := time.Unix(1800000000, 0).UTC()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	move := func(k tcell.Key) { reviewKey(v, k, 0) }
	page := func() string { name, _ := v.pages.GetFrontPage(); return name }
	waf := func(line string) {
		item, ok := wafTerminalRow(line, alertPhaseLive, now)
		if !ok {
			t.Fatal("fixture")
		}
		v.receive(item)
	}
	const login = `{"action":"BANNED","ip":"2001:db8::7","jail":"login","payload":"private"}`
	for _, bad := range []string{"BANS+WAF", "NEXT+BANS+ALL", "BANS+ALL+BANNED", "BANS+ALL\n"} {
		if v.startDashboardFeed(bad) {
			t.Fatal("accepted invalid watch")
		}
	}
	if !v.startDashboardFeed("BANS+ALL") {
		t.Fatal("watch refused")
	}
	waf(`{"action":"SIMULATED-BAN","ip":"2001:db8::7"}`)
	waf(`{"action":"SHADOW-ALERT","ip":"2001:db8::7"}`)
	kernel, ok := kernelTerminalRow("[SYSWARDEN-DROP] SRC=2001:db8::7 DPT=443 PROTO=TCP", alertPhaseLive, now)
	if !ok {
		t.Fatal("kernel fixture")
	}
	v.receive(kernel)
	if v.paused || !v.waitBan || v.table.GetRowCount() != 4 {
		t.Fatal("wrong watch")
	}
	key('?')
	waf(login)
	waf(`{"action":"ALLOWED","ip":"2001:db8::7","jail":"login"}`)
	if !v.paused || v.waitBan || page() != "help" || v.count != 1 {
		t.Fatal("help or selection lost")
	}
	move(tcell.KeyEscape)
	if page() != "bans" {
		t.Fatal("missing automatic list")
	}
	key('p')
	waf(`{"action":"BANNED","ip":"2001:db8::8","jail":"login"}`)
	waf(`{"action":"BANNED","ip":"2001:0db8::7","jail":"Login"}`)
	waf(`{"action":"BANNED","ip":"2001:db8::9","jail":"login"}`)
	waf(`{"action":"BANNED","ip":"2001:db8::9","jail":"other"}`)
	waf(login)
	v.receive(kernel)
	key('L')
	move(tcell.KeyPgUp)
	key(']')
	if v.banRow != 7 {
		t.Fatal("missed normalized IP")
	}
	key('}')
	if v.banRow != 7 {
		t.Fatal("case-insensitive service match")
	}
	move(tcell.KeyEnd)
	key('{')
	for range alertReviewLimit + 1 {
		waf(login)
	}
	for _, width := range []int{60, 80, 120} {
		frame := drawAlertGuide(t, v, p, now, width, 24)
		for _, label := range []string{"Report 4 of 6", "Local blocking unverified", "No evidence exported", "Session gaps", "Enter Review"} {
			if !strings.Contains(frame, label) || strings.Contains(frame, "db8") || strings.Contains(frame, "private") {
				t.Fatal(label, frame)
			}
		}
	}
	move(tcell.KeyEscape)
	if v.selected != 11 || !v.paused || v.filter != "" {
		t.Fatal("cancellation changed the feed")
	}
	key('L')
	move(tcell.KeyHome)
	move(tcell.KeyEnter)
	if v.selected != 4 || !v.showBanReview || !strings.Contains(v.detail.GetText(false), "Allowed: 1") || v.count != alertReviewLimit || v.missed != 1 {
		t.Fatal("lost report or later activity")
	}
	key('L')
	if page() != "bans" || !strings.Contains(drawAlertGuide(t, v, p, now, 60, 24), "Report 1 of 6 | Session row 4") {
		t.Fatal("return lost the inspected receipt")
	}
	move(tcell.KeyEnter)
	key('u')
	if v.selected != 5 {
		t.Fatal("could not inspect later allow")
	}
	move(tcell.KeyEscape)
	move(tcell.KeyEscape)
	key('r')
	key('L')
	move(tcell.KeyEnter)
	if page() != "bans" || !strings.Contains(drawAlertGuide(t, v, p, now, 80, 24), "No visible BANNED report") || v.selected != 5 {
		t.Fatal("escaped active kind filter")
	}
}

func TestAlertBanListDoesNotJoinUnavailableFields(t *testing.T) {
	v, p := newAlertReview(), newTopologyPanel()
	now := time.Unix(1800000000, 0).UTC()
	for range 2 {
		v.receive(terminalAlert{received: now, source: "WAF", code: "BANNED", ip: "unavailable", contextKey: "WAF invalid value", context: "unavailable"})
	}
	for _, key := range "L[{" {
		reviewKey(v, tcell.KeyRune, key)
	}
	out := drawAlertGuide(t, v, p, now, 60, 24)
	if !strings.Contains(out, "Report 2 of 2") || strings.Contains(out, "invalid value") {
		t.Fatal("joined or exposed unavailable values")
	}
	reviewKey(v, tcell.KeyEnter, 0)
	if v.selected != 2 || v.showBanReview || !strings.Contains(v.detail.GetText(false), "Source IP: unavailable") {
		t.Fatal("expected receipt only")
	}
}
