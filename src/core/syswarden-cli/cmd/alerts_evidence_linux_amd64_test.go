package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func TestReceiptEvidenceLabelsAcrossLocalViews(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		source, line, label, meaning string
	}{
		{"KERNEL", "[SYSWARDEN-DROP] SRC=192.0.2.1 DPT=22", "Kernel observation", "cannot prove a packet was dropped"},
		{"WAF", `{"action":"DETECTED","payload":"private"}`, "WAF detection", "Check the response"},
		{"WAF", `{"action":"BANNED","ip":"2001:db8::1","jail":"login"}`, "WAF ban report", "Verify its owner and expiry"},
		{"WAF", `{"action":"SIMULATED-BAN"}`, "WAF simulation", "simulated ban"},
		{"WAF", `{"action":"SHADOW-ALERT"}`, "WAF shadow alert", "Shadow reporting"},
		{"WAF", `{"action":"ALLOWED","jail":"sshd","payload":"Accepted password for private from"}`, "WAF allow report", "cannot prove policy intent"},
		{"WAF", `{"action":"COMPLIANCE-OK","payload":"private"}`, "Compliance OK", "cannot establish packet delivery"},
		{"WAF", `{"action":"COMPLIANCE-DRIFT","payload":"private"}`, "Compliance drift", "approved policy"},
		{"WAF", `{"action":"BANNED","action":"DETECTED","ip":"192.0.2.1"}`, "Unknown report", "ambiguous evidence"},
		{"WAF", `{"private":`, "WAF JSON error", "Decoding failed"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			parse := wafTerminalRow
			if tc.source == "KERNEL" {
				parse = kernelTerminalRow
			}
			item, ok := parse(tc.line, alertPhaseLive, now)
			if ok == (tc.label == "WAF JSON error") {
				t.Fatal("wrong receipt status")
			}
			line := formatAlertTextRow(item, alertPhaseLive)
			if !strings.HasPrefix(line, "[2026-01-01T12:00:00Z] [LIVE] ["+tc.source+"] ["+tc.label+"]") ||
				!strings.Contains(line, "Enforcement unverified") || strings.Contains(line, "private") || strings.Contains(line, "BLOCKED") {
				t.Fatal("wrong text disclosure")
			}
			v, p := newAlertReview(), newTopologyPanel()
			deliverHealth(p, now, "matched", "matched", "matched")
			v.receive(item)
			if v.table.GetCell(1, 3).Text != tc.label {
				t.Fatal("wrong observation label")
			}
			reviewKey(v, tcell.KeyEnter, 0)
			v.receive(item)
			for _, width := range []int{60, 80, 120} {
				detail := drawAlertGuide(t, v, p, now, width, 24)
				if !strings.Contains(detail, tc.label) || !strings.Contains(detail, tc.meaning) ||
					!strings.Contains(detail, "current state: unverified") || strings.Contains(detail, "private") {
					t.Fatal("clipped or unsupported evidence", detail)
				}
			}
			reviewKey(v, tcell.KeyRune, 'N')
			preview := drawAlertGuide(t, v, p, now, 60, 24)
			if !strings.Contains(preview, tc.label) || !strings.Contains(preview, tc.meaning) ||
				strings.Contains(preview, "2001:db8") || strings.Contains(preview, "login") || strings.Contains(preview, "private") {
				t.Fatal("pending preview lost its evidence boundary", preview)
			}
			reviewKey(v, tcell.KeyEscape, 0)
			if !v.paused || v.count != 1 || v.selected != 1 {
				t.Fatal("preview moved the inspection")
			}
		})
	}
}

func TestTextReceiptsSeparateSourceTimeAndWithholdDiagnostics(t *testing.T) {
	at := time.Date(2026, 1, 1, 12, 0, 0, 123, time.UTC)
	row, ok := wafTerminalRow(`{"timestamp":"2026-01-01T13:59:58+02:00","action":"DETECTED","jail":"private\u001b[0m","ip":"192.0.2.1/24"}`, alertPhaseLive, at)
	line := formatAlertTextRow(row, alertPhaseLive)
	if !ok || !strings.HasPrefix(line, "[2026-01-01T12:00:00.000000123Z]") ||
		!strings.Contains(line, "unavailable -> unavailable | Reported 2026-01-01T11:59:58Z") {
		t.Fatal("wrong text fields or receipt time")
	}
	for _, status := range []alertSourceStatus{{Following: true, Notice: "private"}, {TerminalError: "private"}} {
		if got := formatAlertSourceStatus("WAF", status); strings.Contains(got, "private") || strings.Contains(got, "healthy") {
			t.Fatal("untrusted diagnostic or false health")
		}
	}
}

func TestAlertEvidenceFrameRestoresCompleteShortcutsAfterResize(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	v, p := newAlertReview(), newTopologyPanel()
	v.dashboard = true
	frame := alertFrame(v, p, tview.NewTextView(), tview.NewTextView())
	for _, width := range []int{80, 60, 120} {
		screen.SetSize(width, 24)
		frame.SetRect(0, 0, width, 24)
		frame.Draw(screen)
		body := alertScreenText(screen)
		for _, label := range []string{"Esc Dashboard", "Enforcement unverified.", "v Firewall", "Enter Info", "Ctrl+C Exit", "N Step"} {
			if !strings.Contains(body, label) {
				t.Fatal("incomplete frame after resize", label, body)
			}
		}
		if strings.Contains(body, "x Reports") != (width >= 80) {
			t.Fatal("wrong shortcut set after resize")
		}
	}
}
