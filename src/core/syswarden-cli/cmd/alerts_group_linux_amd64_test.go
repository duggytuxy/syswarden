package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestRepeatPauseAndRetainedGroupInspection(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	v, p := newAlertReview(), newTopologyPanel()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	move := func(k tcell.Key) { reviewKey(v, k, 0) }
	add := func(line string, sec int) {
		r, _ := wafTerminalRow(line, alertPhaseLive, now.Add(time.Duration(sec)*time.Second))
		v.receive(r)
	}
	const detection = `{"action":"DETECTED","ip":"192.0.2.7","jail":"login","payload":"private"}`
	add(detection, 7)
	key('i')
	key('s')
	key('P')
	key('R')
	add(detection, 5)
	for _, line := range []string{
		`{"action":"DETECTED","ip":"192.0.2.8","jail":"login"}`,
		`{"action":"DETECTED","ip":"192.0.2.7","jail":"Login"}`,
		`{"action":"DETECTED","ip":"192.0.2.7"}`,
		`{"action":"DETECTED","ip":"192.0.2.7","ip":"192.0.2.7","jail":"login"}`,
		`{"action":"BANNED","ip":"192.0.2.7","jail":"login"}`,
		`{"action":"UNKNOWN","ip":"192.0.2.7","jail":"login"}`,
		`{"action":"UNKNOWN","ip":"192.0.2.7","jail":"login"}`,
	} {
		add(line, 6)
	}
	if v.paused || v.pauseNext || !strings.Contains(v.status.GetText(false), "WAIT REPEAT") {
		t.Fatal("older, incomplete or unrelated receipt triggered the pause")
	}
	key('?')
	add(detection, 6)
	if page, _ := v.pages.GetFrontPage(); page != "help" || !v.paused || v.selected != 10 || v.repeatFrom != 0 {
		t.Fatal("unexpected repeat focus")
	}
	for _, width := range []int{60, 80} {
		help := drawAlertGuide(t, v, p, now.Add(9*time.Second), width, 24)
		for _, label := range []string{"R Wait for repeat", "G Group by kind", "Filter feed", "Clear filters", "Same IP and context", "( ) Same service", "Ctrl+C Exit"} {
			if !strings.Contains(help, label) {
				t.Fatalf("help at %d columns lacks %q\n%s", width, label, help)
			}
		}
	}
	key('?')
	key('G')
	move(tcell.KeyHome)
	move(tcell.KeyRight)
	for range alertReviewLimit + 1 {
		add(detection, 8)
	}
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}} {
		out := drawAlertGuide(t, v, p, now.Add(9*time.Second), size[0], size[1])
		flat := strings.Join(strings.Fields(out), " ")
		for _, want := range []string{"Receipt group | WAF detection", "Retained 3 | Pending 128", "Earliest UTC 2026-01-01 12:00:05", "Latest UTC 2026-01-01 12:00:07", "Receipt 2/3", "> 2 2026-01-01 12:00:05 2", "Session gaps"} {
			if !strings.Contains(flat, want) {
				t.Fatal("missing repeat evidence", want, out)
			}
		}
		for _, hidden := range []string{"192.0.2.", "private", "login"} {
			if strings.Contains(out, hidden) {
				t.Fatal("summary disclosed receipt fields")
			}
		}
	}
	move(tcell.KeyEscape)
	if v.selected != 10 || v.missed != 1 || !v.paused {
		t.Fatal("preview moved the feed")
	}
	key('G')
	move(tcell.KeyLeft)
	move(tcell.KeyEnter)
	if v.selected != 2 || !strings.Contains(v.detail.GetText(false), "Session row 2 | WAF") {
		t.Fatal("opened wrong receipt")
	}
	key('G')
	key('p')
	if v.paused || v.repeatFrom != 0 || v.count != 0 || v.retained != alertReviewLimit || v.address == "" || v.contextKey == "" {
		t.Fatal("resume rearmed or lost filters")
	}
	key('G')
	move(tcell.KeyHome)
	move(tcell.KeyEnter)
	if v.selected != 12 {
		t.Fatal("wrapped window selected a lost receipt")
	}
}

func TestRepeatWatchRequiresTwoRetainedExactKeys(t *testing.T) {
	v := newAlertReview()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	add := func(proto string) {
		r, ok := kernelTerminalRow("[SYSWARDEN-DROP] SRC=192.0.2.7 DPT=443 PROTO="+proto, alertPhaseLive, time.Now())
		if !ok {
			t.Fatal("synthetic kernel observation unavailable")
		}
		v.receive(r)
	}
	key('R')
	add("TCP")
	add("UDP")
	for range alertReviewLimit - 2 {
		add("bad-field")
	}
	add("TCP")
	if v.paused || v.evicted != 1 {
		t.Fatal("matched an evicted or ambiguous key")
	}
	add("TCP")
	if !v.paused || v.selected != alertReviewLimit+2 {
		t.Fatal("missed repeated kernel key")
	}
	key('p')
	key('R')
	key('f')
	if v.repeatFrom != 0 {
		t.Fatal("changed source retained the watch")
	}
	key('R')
	key('P')
	if v.repeatFrom != 0 || !v.pauseNext {
		t.Fatal("conflicting watches")
	}
}

func TestRepeatWireRequiresSingleChoice(t *testing.T) {
	for _, choice := range []string{"PAIR+ALL", "PAIR+KERNEL", "PAIR+WAF+COMPLIANCE-DRIFT", "PAIR+WAF+BANNED", "PAIR+NEXT+ALL", "NEXT+PAIR+WAF", "PAIR+PAIR+ALL", "PAIR+WAF+JSON ERROR", "PAIR+WAF+COMPLIANCE-DRIFT\nextra"} {
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := write.WriteString("syswarden.alerts.v1 " + choice + "\n")
		closeErr := write.Close()
		if writeErr != nil || closeErr != nil {
			if err := read.Close(); err != nil {
				t.Error(err)
			}
			t.Fatal("selection write failed", writeErr, closeErr)
		}
		wire, err := dashboardSelection(read)
		if closeErr := read.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		v := newAlertReview()
		switch choice {
		case "PAIR+ALL", "PAIR+KERNEL", "PAIR+WAF+COMPLIANCE-DRIFT", "PAIR+WAF+BANNED":
			if err != nil || wire != choice || !v.startDashboardFeed(wire) || v.repeatFrom != 1 || v.pauseNext {
				t.Fatal("lost requested watch", choice)
			}
		default:
			if err == nil || wire != "" || v.startDashboardFeed(choice) || v.dashboard {
				t.Fatal("unexpected watch", choice)
			}
		}
	}
}
