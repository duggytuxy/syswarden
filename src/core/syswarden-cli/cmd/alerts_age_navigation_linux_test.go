package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestReceiptAgeJumpUsesOnlyRetainedMatches(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	v := newAlertReview()
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	enter := func() { reviewKey(v, tcell.KeyEnter, 0) }
	draw := func() { v.renderHealth(newTopologyPanel(), now) }
	add := func(age time.Duration, source string) {
		v.receive(terminalAlert{received: now.Add(-age), source: source, ip: "192.0.2.9"})
	}
	// Force wrap in the retained ring and hide the last unfiltered row.
	for range alertReviewLimit {
		add(time.Hour, "WAF")
	}
	add(75*time.Second, "KERNEL")
	add(70*time.Second, "KERNEL")
	want := v.selected
	add(time.Second, "KERNEL")
	add(time.Second, "WAF")
	key('f')
	focus := v.selected
	key('m')
	add(time.Hour, "KERNEL")
	draw()
	key('[')
	draw()
	if v.selected != focus || !strings.Contains(v.health.GetText(false), "> 1m to <5m") {
		t.Fatal("moved focus or picked pending")
	}
	key(']')
	enter()
	if page, _ := v.pages.GetFrontPage(); page != "detail" || v.selected != want || !v.paused || v.count != 1 || !strings.Contains(v.detail.GetText(false), "Filtered row 2 of 3") {
		t.Fatal("age navigation lost scope", page, v.selected, want)
	}
	key('m')
	draw()
	key(']')
	draw()
	if !strings.Contains(v.health.GetText(false), "> Under 1m") {
		t.Fatal("wrong age")
	}
	now = now.Add(time.Minute)
	draw()
	enter()
	if page, _ := v.pages.GetFrontPage(); page != "health" || v.selected != want || v.agePick != 0 {
		t.Fatal("clock silently rebound selection")
	}
	key(']')
	draw()
	enter()
	if v.selected != focus {
		t.Fatal("did not select latest retained row")
	}
}

func TestAgeJumpDoesNotOpenPendingOrFilteredRows(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	v := newAlertReview()
	v.receive(terminalAlert{source: "WAF", received: now})
	reviewKey(v, tcell.KeyRune, 'f')
	reviewKey(v, tcell.KeyRune, 'm')
	v.receive(terminalAlert{source: "KERNEL", received: now})
	v.renderHealth(newTopologyPanel(), now)
	for _, k := range "[]" {
		reviewKey(v, tcell.KeyRune, k)
	}
	reviewKey(v, tcell.KeyEnter, 0)
	if page, _ := v.pages.GetFrontPage(); page != "health" || v.agePick != 0 || v.count != 1 {
		t.Fatal("pending row disclosed")
	}
}
