package cmd

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestOverlapWatchPinsTheNearestOtherSource(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	move := func(k tcell.Key) { reviewKey(v, k, 0) }
	page := func() string { name, _ := v.pages.GetFrontPage(); return name }
	kernel, ok := kernelTerminalRow("[SYSWARDEN-DROP] SRC=2001:db8::7 DPT=443 PROTO=TCP", alertPhaseLive, now)
	waf, parsed := wafTerminalRow(`{"action":"SIMULATED-BAN","ip":"2001:0db8::7","jail":"login","payload":"private"}`, alertPhaseLive, now.Add(3*time.Second))
	if !ok || !parsed || kernel.ip != waf.ip || kernel.ip == "unavailable" {
		t.Fatal("missing normalized receipts")
	}
	v.receive(waf)
	key('i')
	key('W')
	key('B')
	v.receive(kernel)
	v.receive(kernel)
	other := waf
	other.ip = "2001:db8::8"
	v.receive(other)
	other = kernel
	other.ip = "2001:db8::8"
	v.receive(other)
	for _, line := range []string{
		`{"action":"UNKNOWN","ip":"2001:db8::7"}`,
		`{"action":"DETECTED","ip":"2001:db8::7","ip":"2001:db8::7"}`,
		`{"action":"DETECTED","ip":"2001:db8::7"`,
	} {
		r, _ := wafTerminalRow(line, alertPhaseLive, now)
		v.receive(r)
	}
	if v.paused || v.openOnRepeat || !strings.Contains(v.status.GetText(false), "WAIT BOTH") {
		t.Fatal("an older, ambiguous or hidden match triggered the watch")
	}
	key('?')
	v.receive(waf)
	if page() != "help" || !v.paused || v.waitBoth || v.repeatFrom != 0 || !strings.Contains(drawAlertGuide(t, v, p, now, 60, 24), "B Same IP, both sources") {
		t.Fatal("watch replaced help or stayed active")
	}
	move(tcell.KeyEscape)
	move(tcell.KeyLeft)
	for range alertReviewLimit + 1 {
		v.receive(kernel)
	}
	if page() != "health" || !v.showOverlap || v.selected != 9 || v.missed != 1 {
		t.Fatal("arrival changed selection")
	}
	for _, width := range []int{60, 80, 120} {
		frame := drawAlertGuide(t, v, p, now.Add(5*time.Second), width, 24)
		for _, label := range []string{"> Session row 3 | Kernel observation", "Session row 9 | WAF simulation", "Receipt interval 3s", "Session gaps", "common incident or block"} {
			if !strings.Contains(frame, label) || strings.Contains(frame, "db8") || strings.Contains(frame, "private") || strings.Contains(frame, "login") {
				t.Fatal("incorrect comparison or exposed fields", label, frame)
			}
		}
	}
	move(tcell.KeyEscape)
	if v.selected != 9 || page() != "feed" {
		t.Fatal("cancel moved the feed")
	}
	key('B')
	move(tcell.KeyLeft)
	move(tcell.KeyEnter)
	if page() != "detail" || !strings.Contains(v.detail.GetText(false), "Session row 3 | KERNEL") || !v.paused || v.count != alertReviewLimit {
		t.Fatal("inspection lost the selected receipt or pending window")
	}
	key('p')
	if v.paused || v.waitBoth || v.count != 0 || v.address != kernel.ip {
		t.Fatal("resume rearmed the watch or lost the filter")
	}
}

func TestOverlapWatchRequiresRetainedReceiptsAndOneChoice(t *testing.T) {
	for _, choice := range []string{"BOTH+ALL", "BOTH+KERNEL", "BOTH+WAF", "BOTH+WAF+DETECTED", "NEXT+BOTH+ALL", "BOTH+ALL\nextra"} {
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
			if choice != "BOTH+ALL" {
				if err == nil || wire != "" || v.startDashboardFeed(choice) || v.dashboard {
					t.Fatal("accepted invalid watch")
				}
				return
			}
			if err != nil || wire != choice || !v.startDashboardFeed(wire) || !v.waitBoth {
				t.Fatal("missing watch")
			}
			now := time.Unix(1800000000, 0).UTC()
			kernel, _ := kernelTerminalRow("[SYSWARDEN-DROP] SRC=192.0.2.7 DPT=443 PROTO=TCP", alertPhaseLive, now)
			waf, _ := wafTerminalRow(`{"action":"DETECTED","ip":"192.0.2.7"}`, alertPhaseLive, now.Add(time.Second))
			v.receive(kernel)
			for range alertReviewLimit - 1 {
				v.receive(terminalAlert{received: now, source: "WAF", ip: "unavailable", code: "DETECTED"})
			}
			v.receive(waf)
			if v.paused || v.evicted != 1 {
				t.Fatal("an evicted observation completed the pair")
			}
			v.receive(kernel)
			frame := drawAlertGuide(t, v, newTopologyPanel(), now, 60, 24)
			if !v.paused || !v.showOverlap || !strings.Contains(frame, "clock reversed") || !strings.Contains(frame, "> Session row 130") {
				t.Fatal("lost reverse source order or sorted by time", frame)
			}
			reviewKey(v, tcell.KeyEnter, 0)
			if !strings.Contains(v.detail.GetText(false), "Session row 130") {
				t.Fatal("opened wrong receipt")
			}
			for _, ch := range "pBB" {
				reviewKey(v, tcell.KeyRune, ch)
			}
			if v.waitBoth || v.repeatFrom != 0 {
				t.Fatal("watch failed to cancel")
			}
			for _, ch := range "BfB" {
				reviewKey(v, tcell.KeyRune, ch)
			}
			if v.filter != "KERNEL" || v.waitBoth || v.repeatFrom != 0 {
				t.Fatal("a single source allowed both sources")
			}
			reviewKey(v, tcell.KeyRune, 'p')
			reviewKey(v, tcell.KeyRune, 'B')
			reviewKey(v, tcell.KeyEnter, 0)
			frame = drawAlertGuide(t, v, newTopologyPanel(), now, 60, 24)
			if !strings.Contains(frame, "No earlier match") || strings.Contains(frame, "WAF detection") || v.selected != 130 {
				t.Fatal("paused comparison used a hidden receipt")
			}
		})
	}
}
