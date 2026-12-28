package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardKindWireBindsLiveFilter(t *testing.T) {
	check := func(body, want string) {
		t.Helper()
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		defer write.Close()
		if _, err := write.WriteString(body); err != nil || write.Close() != nil {
			t.Fatal("pipe write failed")
		}
		choice, err := dashboardSelection(read)
		if choice != want || (err == nil) != (want != "") {
			t.Fatalf("unexpected choice %q for %q", choice, body)
		}
	}
	const header = "syswarden.alerts.v1 "
	for _, code := range []string{"DETECTED", "BANNED", "SIMULATED-BAN", "SHADOW-ALERT", "ALLOWED", "COMPLIANCE-OK", "COMPLIANCE-DRIFT", "JSON ERROR"} {
		choice := "WAF+" + code
		check(header+choice+"\n", choice)
		source, k, ok := dashboardFilter(choice)
		if !ok || source != "WAF" || k == 0 || reportKinds[k-1].code != code {
			t.Fatal("wire kind and live viewer disagree", code)
		}
		check(header+choice+"\n"+strings.Repeat("x", 80), "")
	}
	for _, bad := range []string{"WAF+", "WAF+UNKNOWN", "WAF+detected", "ALL+DETECTED", "KERNEL+BANNED",
		"WAF+OBSERVATION", "WAF+DETECTED+IP", "WAF+JSON ERROR ", "WAF+BANNED\n" + header + "WAF", "PEER+DETECTED"} {
		check(header+bad+"\n", "")
	}
}

func TestLiveKindChoicePreservesFiltersAndPausedReceipt(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	move := func(k tcell.Key) { reviewKey(v, k, 0) }
	add := func(action, ip, service string) {
		item, ok := wafTerminalRow(`{"action":"`+action+`","ip":"`+ip+`","jail":"`+service+`","payload":"hidden"}`, alertPhaseLive, now)
		if !ok {
			t.Fatal("synthetic event rejected")
		}
		v.receive(item)
	}
	draw := func(want ...string) {
		t.Helper()
		for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}} {
			out := drawAlertGuide(t, v, p, now, size[0], size[1])
			flat := strings.Join(strings.Fields(out), " ")
			for _, text := range want {
				if !strings.Contains(flat, text) {
					t.Fatalf("missing %q in %s", text, out)
				}
			}
			for _, secret := range []string{"hidden", "192.0.2.", "WEB-SCAN"} {
				if strings.Contains(out, secret) {
					t.Fatal("report preview exposed receipt fields")
				}
			}
		}
	}
	key('/')
	move(tcell.KeyRight)
	move(tcell.KeyRight)
	draw("> WAF detection 0 0", "Following. New receipts")
	move(tcell.KeyEnter)
	if v.paused || v.kind == 0 || v.marker != nil || v.filter != "" {
		t.Fatal("first choice requires an event or changed source")
	}
	const ip, service = "192.0.2.1", "WEB-SCAN"
	for _, act := range []string{"DETECTED", "SHADOW-ALERT", "SHADOW-ALERT", "DETECTED"} {
		add(act, ip, service)
	}
	add("DETECTED", "192.0.2.2", service)
	add("DETECTED", ip, "OTHER")
	move(tcell.KeyHome)
	key('s')
	key('i')
	key('f')
	key('f')
	checkAlertSelection(t, v, "WAF", 2, 1)
	key('/')
	for range 3 {
		move(tcell.KeyRight)
	}
	for range alertReviewLimit {
		add("ALLOWED", ip, "OTHER")
	}
	add("SHADOW-ALERT", ip, service)
	draw("All report kinds 4 1", "WAF detection 2 0", "> WAF shadow alert 2 1", "Paused. Arrivals stay pending")
	key('?')
	move(tcell.KeyEscape)
	draw("> WAF shadow alert 2 1")
	move(tcell.KeyEscape)
	checkAlertSelection(t, v, "WAF", 2, 1)
	key('/')
	for range 3 {
		move(tcell.KeyDown)
	}
	move(tcell.KeyEnter)
	checkAlertSelection(t, v, "WAF", 2, 3)
	key('/')
	move(tcell.KeyHome)
	move(tcell.KeyEnter)
	checkAlertSelection(t, v, "WAF", 4, 1)
	if !v.paused || v.filter != "WAF" || v.kind != 0 || v.contextKey != "WAF "+service || v.address != ip || v.missed != 1 {
		t.Fatal("choice changed another filter, pause or loss accounting")
	}
	key('/')
	for range 4 {
		move(tcell.KeyDown)
	}
	move(tcell.KeyEnter)
	move(tcell.KeyUp)
	key('r')
	checkAlertSelection(t, v, "WAF", 4, 2)
	key('p')
	checkAlertSelection(t, v, "WAF", 1, v.seen)
	if v.paused || v.hiddenSelection != 0 || v.count != 0 || v.evicted != 6 || v.missed != 1 {
		t.Fatal("resume revived an old selection or lost arrivals")
	}
}

func TestLiveKindChoiceRespectsNarrowSource(t *testing.T) {
	for _, test := range []struct{ source, last string }{
		{"KERNEL", "OBSERVATION"}, {"WAF BANS", "BANNED"}, {"WAF", "JSON ERROR"},
	} {
		v := newAlertReview()
		v.setFilter(test.source, "", "")
		reviewKey(v, tcell.KeyRune, '/')
		reviewKey(v, tcell.KeyEnd, 0)
		reviewKey(v, tcell.KeyDown, 0)
		reviewKey(v, tcell.KeyRune, 'c')
		reviewKey(v, tcell.KeyEnter, 0)
		if v.kind == 0 || reportKinds[v.kind-1].code != test.last || v.filter != test.source {
			t.Fatal("picker exceeded current source", test.source)
		}
	}
}

func TestLiveKindPauseOnEmptyViewHasNoOldSelection(t *testing.T) {
	v := newAlertReview()
	alert := terminalAlert{source: "WAF", code: "BANNED"}
	v.receive(alert)
	checkAlertSelection(t, v, "WAF", 1, 1)
	_, kind, ok := dashboardFilter("WAF+DETECTED")
	if !ok {
		t.Fatal("missing WAF choice")
	}
	v.setFilterKind("WAF", "", "", kind)
	v.receive(alert)
	reviewKey(v, tcell.KeyRune, 'p')
	if !v.paused || v.marker != nil || v.selected != 0 {
		t.Fatal("paused empty feed retained a hidden selection")
	}
	v.setFilterKind("WAF", "", "", 0)
	checkAlertSelection(t, v, "WAF", 2, 2)
	// A choice made while paused must still be restored.
	reviewKey(v, tcell.KeyHome, 0)
	v.setFilterKind("WAF", "", "", kind)
	v.setFilterKind("WAF", "", "", 0)
	checkAlertSelection(t, v, "WAF", 2, 1)
}
