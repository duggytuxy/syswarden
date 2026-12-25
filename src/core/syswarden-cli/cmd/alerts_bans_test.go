package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestReportedBansRequireExplicitWAFAction(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	v := newAlertReview()
	for _, line := range []string{
		`{"ip":"192.0.2.8"}`, `{"action":"BANNED"}`, `{"action":"BANNED","ip":"bogus"}`, `{"action":"SIMULATED-BAN"}`, `{"action":"SHADOW-ALERT"}`,
		`{"action":"SIMULATED-BAN","action":"BANNED","ip":"192.0.2.8"}`, `{"Action":"BANNED","ip":"192.0.2.8"}`,
		`{"action":"BANNED","ip":"192.0.2.8","IP":"192.0.2.9"}`,
		`{"action":"BANNED","ip":"192.0.2.8","jail":"one","ja\u0069l":"two"}`,
		`{"action":"BANNED","ip":"192.0.2.8","timestamp":null,"timestamp":"2026-01-01T00:00:00Z"}`,
	} {
		row, err := parseWAFAlertRow(line, alertPhaseLive, now)
		if err != nil || strings.Contains(formatAlertTextRow(row), "[BANNED]") {
			t.Fatal("incorrect text status", err)
		}
		r, _ := wafTerminalRow(line, alertPhaseLive, now)
		if r.code == "BANNED" {
			t.Fatal("ambiguous or simulated ban")
		}
		v.receive(r)
	}
	v.receive(terminalAlert{source: "KERNEL", code: "BANNED"})
	r, ok := wafTerminalRow(`{"action":"BANNED","jail":"login","ip":"192.0.2.8","payload":"private"}`, alertPhaseLive, now)
	if !ok || r.code != "BANNED" {
		t.Fatal("explicit ban missing")
	}
	v.receive(r)
	reviewKey(v, tcell.KeyRune, 'b')
	if v.table.GetRowCount() != 2 || !strings.Contains(v.status.GetText(false), "WAF BANS") {
		t.Fatal("incorrect ban filter")
	}
	reviewKey(v, tcell.KeyRune, 'i')
	reviewKey(v, tcell.KeyEnter, 0)
	detail := v.detail.GetText(false)
	if !strings.Contains(detail, "WAF reported a ban") || !strings.Contains(detail, "unverified") || strings.Contains(detail, "private") {
		t.Fatal(detail)
	}
	v.receive(r)
	r.ip = "192.0.2.19"
	v.receive(r)
	if v.table.GetRowCount() != 2 || v.count != 2 {
		t.Fatal("pending row disclosed")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyRune, 'p')
	if v.table.GetRowCount() != 3 || v.address != "192.0.2.8" {
		t.Fatal("lost address filter")
	}
	reviewKey(v, tcell.KeyRune, 'b')
	if v.filter != "" || v.address != "192.0.2.8" {
		t.Fatal("lost independent address selection")
	}
}
