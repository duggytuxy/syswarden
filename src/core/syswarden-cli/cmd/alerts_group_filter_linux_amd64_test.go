package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestFilterReceiptGroupKeepsExactSelectionAndPendingOrder(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	move := func(k tcell.Key) { reviewKey(v, k, 0) }
	page := func() string { name, _ := v.pages.GetFrontPage(); return name }
	add := func(proto string) {
		r, ok := kernelTerminalRow("[SYSWARDEN-DROP] SRC=192.0.2.7 DPT=443 PROTO="+proto, alertPhaseLive, now)
		if !ok {
			t.Fatal("missing kernel fixture")
		}
		v.receive(r)
	}
	add("TCP")
	key('W')
	add("TCP")
	add("UDP")
	if v.paused || !strings.Contains(v.status.GetText(false), "WAIT GROUP") {
		t.Fatal("old or partial key triggered a group")
	}
	key('?')
	add("TCP")
	if !v.paused || page() != "help" || v.openOnRepeat || v.repeatFrom != 0 {
		t.Fatal("arrival interrupted help or left a watch active")
	}
	for _, width := range []int{60, 80, 120} {
		frame := drawAlertGuide(t, v, p, now, width, 24)
		for _, label := range []string{"W Open group on repeat", "F Filter group", "G Group by kind", "Ctrl+C Exit", "( ) Same service", "x Reports  [ ] Pick", "Left/Right Receipt"} {
			if !strings.Contains(frame, label) {
				t.Fatal("clipped group help", label, frame)
			}
		}
	}
	move(tcell.KeyEscape)
	add("UDP")
	add("TCP")
	if page() != "health" || !v.showGroup || v.selected != 4 || v.count != 2 {
		t.Fatal("wrong repeated group")
	}
	move(tcell.KeyHome)
	move(tcell.KeyRight)
	for _, width := range []int{60, 80, 120} {
		frame := drawAlertGuide(t, v, p, now, width, 24)
		for _, label := range []string{"Receipt 2/3", "F Filter group and stay paused", "Retained 3 | Pending 1"} {
			if !strings.Contains(frame, label) || strings.Contains(frame, "192.0.2.") || strings.Contains(frame, "TCP") {
				t.Fatal("incomplete or overexposed group", frame)
			}
		}
	}
	key('F')
	checkAlertSelection(t, v, "KERNEL", 3, 2)
	if page() != "feed" || !v.paused || v.count != 2 || v.address != "192.0.2.7" || v.contextKey != "KERNEL DROP PORT: 443 PROTO: TCP" || v.kind != 1 || v.filter != "" {
		t.Fatal("filter lost selection, changed source or consumed pending rows")
	}
	key('N')
	move(tcell.KeyEnter)
	checkAlertSelection(t, v, "KERNEL", 4, 6)
	if page() != "detail" || !v.paused || v.count != 0 || v.retained != 6 {
		t.Fatal("step advanced to a different protocol")
	}
	key('G')
	move(tcell.KeyHome)
	key('F')
	checkAlertSelection(t, v, "KERNEL", 4, 1)
	key('c')
	checkAlertSelection(t, v, "KERNEL", 6, 1)
	key('p')
	key('W')
	key('R')
	add("TCP")
	key('W')
	add("TCP")
	if v.paused {
		t.Fatal("switching modes reused an earlier matching row")
	}
	key('/')
	add("TCP")
	if !v.paused || page() != "kinds" || v.openOnRepeat {
		t.Fatal("arrival displaced a kind choice")
	}
	move(tcell.KeyEscape)
	if page() != "feed" {
		t.Fatal("unexpected group after canceling the chooser")
	}
	key('p')
	add("bad-field")
	key('G')
	key('F')
	if page() != "health" || v.contextKey != "" || v.address != "" || v.kind != 0 {
		t.Fatal("incomplete group supplied a filter")
	}
}

func TestDashboardGroupWatchUsesOnlyOneClosedChoice(t *testing.T) {
	for _, choice := range []string{"VIEW+ALL", "VIEW+KERNEL", "VIEW+WAF+COMPLIANCE-DRIFT", "VIEW+WAF+JSON ERROR", "VIEW+PAIR+ALL", "NEXT+VIEW+ALL", "VIEW+WAF+COMPLIANCE-DRIFT\nextra"} {
		t.Run(choice, func(t *testing.T) {
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			if _, err := write.WriteString("syswarden.alerts.v1 " + choice + "\n"); err != nil || write.Close() != nil {
				t.Fatal("selection write failed")
			}
			wire, err := dashboardSelection(read)
			v := newAlertReview()
			switch choice {
			case "VIEW+ALL", "VIEW+KERNEL", "VIEW+WAF+COMPLIANCE-DRIFT":
				if err != nil || wire != choice || !v.startDashboardFeed(wire) || !v.openOnRepeat || v.repeatFrom != 1 || v.pauseNext {
					t.Fatal("lost requested group watch")
				}
			default:
				if err == nil || wire != "" || v.startDashboardFeed(choice) || v.dashboard {
					t.Fatal("accepted invalid watch")
				}
				return
			}
			now := time.Unix(1800000000, 0).UTC()
			kernel, _ := kernelTerminalRow("[SYSWARDEN-DROP] SRC=192.0.2.7 DPT=443 PROTO=TCP", alertPhaseLive, now)
			waf, _ := wafTerminalRow(`{"action":"COMPLIANCE-DRIFT","ip":"192.0.2.7","jail":"login"}`, alertPhaseLive, now)
			for _, r := range []terminalAlert{kernel, kernel, waf, waf, waf} {
				v.receive(r)
			}
			if page, _ := v.pages.GetFrontPage(); page != "health" || !v.showGroup || !v.paused || v.openOnRepeat {
				t.Fatal("did not open group")
			}
			reviewKey(v, tcell.KeyRune, 'F')
			if v.filter == "WAF" {
				checkAlertSelection(t, v, "WAF", 2, 4)
				if v.count != 1 || v.contextKey != "WAF login" {
					t.Fatal("changed the WAF group")
				}
			} else {
				checkAlertSelection(t, v, "KERNEL", 2, 2)
				if v.count != 3 {
					t.Fatal("lost pending WAF receipts")
				}
			}
		})
	}
}
