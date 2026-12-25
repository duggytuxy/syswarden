package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestAlertAddressNavigationStaysWithinVisibleReceipts(t *testing.T) {
	v := newAlertReview()
	at := time.Unix(1600000000, 0)
	kernel, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=2001:db8::8 DPT=22", alertPhaseLive, at)
	if !ok {
		t.Fatal("kernel fixture")
	}
	v.receive(kernel)
	for _, line := range []string{
		`{"action":"DETECTED","ip":"2001:db8::8","IP":"2001:db8::8"}`,
		`{"action":"SIMULATED-BAN","ip":"2001:db8::99"}`,
		`{"action":"BANNED","ip":"2001:db8:0::8","jail":"ssh","timestamp":"2026-01-02T00:00:00Z"}`,
		`{"action":"BANNED","ip":"2001:db8::9","jail":"ssh"}`,
		`{"action":"SHADOW-ALERT","ip":"2001:db8::8","timestamp":"2026-01-01T00:00:00Z"}`,
	} {
		r, ok := wafTerminalRow(line, alertPhaseLive, at)
		if !ok {
			t.Fatal("WAF fixture")
		}
		v.receive(r)
	}
	reviewKey(v, tcell.KeyEnter, 0)
	check := func(row uint64, summary string) {
		t.Helper()
		if msg := v.detail.GetText(false); v.selected != row || !strings.Contains(msg, summary) || !strings.Contains(msg, "current state: unverified") {
			t.Fatal(v.selected, msg)
		}
	}
	check(6, "Same IP in view: 3 of 3 | WAF bans: 1 | Kernel: 1")
	for range alertReviewLimit + 3 {
		v.receive(kernel)
	}
	key := func(r rune) { reviewKey(v, tcell.KeyRune, r) }
	key('[')
	check(4, "Same IP in view: 2 of 3")
	key('[')
	key('[')
	check(1, "Same IP in view: 1 of 3")
	key(']')
	check(4, "Same IP in view: 2 of 3")
	reviewKey(v, tcell.KeyEscape, 0)
	key('b')
	reviewKey(v, tcell.KeyEnter, 0)
	key('[')
	key(']')
	check(4, "Same IP in view: 1 of 1 | WAF bans: 1 | Kernel: 0")
	if v.missed != 3 || v.count != alertReviewLimit || v.filter != "WAF BANS" || !v.paused {
		t.Fatal("changed snapshot")
	}
	key('p')
	if v.table.GetRowCount() != 1 || v.marker != nil {
		t.Fatal("evicted row retained")
	}
}

func TestAlertAddressNavigationRefusesAmbiguousSource(t *testing.T) {
	v := newAlertReview()
	for _, line := range []string{
		`{"action":"DETECTED","ip":"192.0.2.1","ip":"192.0.2.8"}`,
		`{"action":"ALLOWED","IP":"192.0.2.8","payload":"sensitive"}`,
		`{"action":"SHADOW-ALERT","ip":"192.0.2.8","jail":"a","Jail":"b"}`,
		`{"action":"BANNED","ip":"192.0.2.8","timestamp":null,"Timestamp":"2026-01-01T00:00:00Z"}`,
	} {
		r, ok := wafTerminalRow(line, alertPhaseLive, time.Unix(1, 0))
		if !ok || r.ip != "unavailable" || r.code != "UNKNOWN" || r.contextKey != "" || !r.reported.IsZero() {
			t.Fatal("ambiguous fields retained")
		}
		v.receive(r)
	}
	reviewKey(v, tcell.KeyEnter, 0)
	old := v.selected
	reviewKey(v, tcell.KeyRune, '[')
	if old != v.selected || strings.Contains(v.detail.GetText(false), "Same IP") {
		t.Fatal("joined unknown subjects")
	}
}
