package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func checkAlertSelection(t *testing.T, v *alertReview, source string, rows int, number uint64) {
	t.Helper()
	if v.table.GetRowCount() != rows+1 || v.marker == nil || v.marker.Text != ">" {
		t.Fatalf("unexpected selection or row count: %s", v.status.GetText(false))
	}
	row, _ := v.table.GetSelection()
	item := v.table.GetCell(row, 0).GetReference().(terminalAlert)
	if item.number != number || item.source != source || v.marker != v.table.GetCell(row, 0) {
		t.Fatalf("want %s row %d, got %s row %d", source, number, item.source, item.number)
	}
}

func TestAlertReviewFilterFollowsMatchingReceipts(t *testing.T) {
	v := newAlertReview()
	now := time.Date(2026, 9, 9, 12, 30, 0, 0, time.UTC)
	kernel, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=192.0.2.1 DPT=22", alertPhaseLive, now)
	if !ok {
		t.Fatal("kernel fixture rejected")
	}
	waf, ok := wafTerminalRow(`{"action":"DETECTED"}`, alertPhaseLive, now)
	if !ok {
		t.Fatal("WAF fixture rejected")
	}
	malformed, ok := wafTerminalRow(`{"payload":"private"`, alertPhaseLive, now)
	if ok {
		t.Fatal("malformed fixture accepted")
	}
	v.receive(waf)
	v.receive(kernel)
	v.receive(malformed)
	v.receive(kernel)
	reviewKey(v, tcell.KeyRune, 'f')
	checkAlertSelection(t, v, "KERNEL", 2, 4)
	reviewKey(v, tcell.KeyRune, 'f')
	checkAlertSelection(t, v, "WAF", 2, 3)
	if v.paused || !strings.Contains(v.status.GetText(false), "Filter WAF Rows 2/4") {
		t.Fatal("filter paused the stream or misrepresented retained rows")
	}
	reviewKey(v, tcell.KeyEnter, 0)
	detail := v.detail.GetText(false)
	if !strings.Contains(detail, "Session row 3") || !strings.Contains(detail, "JSON ERROR") || strings.Contains(detail, "private") {
		t.Fatal("malformed record lost its session identity or disclosed input")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyHome, 0)
	checkAlertSelection(t, v, "WAF", 2, 1)
	reviewKey(v, tcell.KeyRune, 'f')
	checkAlertSelection(t, v, "WAF", 4, 1)
	if !v.paused || !strings.Contains(v.status.GetText(false), "Filter ALL") {
		t.Fatal("cycling back to all lost pause or selection")
	}
}

func TestAlertReviewFilterEvictsAcrossBothSources(t *testing.T) {
	v := newAlertReview()
	waf := terminalAlert{source: "WAF", code: "DETECTED"}
	kernel := terminalAlert{source: "KERNEL", code: "OBSERVATION"}
	reviewKey(v, tcell.KeyRune, 'f')
	v.receive(waf)
	v.receive(kernel)
	for range alertReviewLimit - 1 {
		v.receive(waf)
	}
	// The first eviction was hidden. The next one removes the sole match.
	checkAlertSelection(t, v, "KERNEL", 1, 2)
	v.receive(waf)
	for _, key := range []tcell.Key{tcell.KeyUp, tcell.KeyDown, tcell.KeyHome, tcell.KeyEnter} {
		reviewKey(v, key, 0)
	}
	if page, _ := v.pages.GetFrontPage(); page != "feed" || v.paused || v.marker != nil || v.table.GetRowCount() != 1 || v.evicted != 2 {
		t.Fatal("empty filter retained a selectable row or lost global evictions")
	}
	v.receive(kernel)
	checkAlertSelection(t, v, "KERNEL", 1, alertReviewLimit+3)
	reviewKey(v, tcell.KeyRune, 'c')
	checkAlertSelection(t, v, "KERNEL", alertReviewLimit, alertReviewLimit+3)
	if first := v.table.GetCell(1, 0).GetReference().(terminalAlert); first.number != 4 || v.evicted != 3 {
		t.Fatal("clearing the filter resurrected expired rows")
	}
}

func TestAlertReviewFilteredPauseResizeAndLoss(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	v := newAlertReview()
	pair := func() {
		v.receive(terminalAlert{source: "KERNEL", code: "OBSERVATION"})
		v.receive(terminalAlert{source: "WAF", code: "DETECTED"})
	}
	for range alertReviewLimit / 2 {
		pair()
	}
	reviewKey(v, tcell.KeyRune, 'f')
	reviewKey(v, tcell.KeyUp, 0)
	for range alertReviewLimit/2 + 1 {
		pair()
	}
	checkAlertSelection(t, v, "KERNEL", 64, 125)
	reviewKey(v, tcell.KeyRune, 'c')
	checkAlertSelection(t, v, "KERNEL", 128, 125)
	reviewKey(v, tcell.KeyRune, 'f')
	for _, size := range [][2]int{{120, 40}, {80, 24}, {150, 45}} {
		width, height := size[0], size[1]
		screen.SetSize(width, height)
		v.status.SetRect(1, 4, width-2, 1)
		v.pages.SetRect(1, 5, width-2, height-8)
		v.status.Draw(screen)
		v.pages.Draw(screen)
		rendered := alertScreenText(screen)
		for _, want := range []string{"PAUSED", "Filter KERNEL", "Rows 64/128", "Pending 128/128", "Missed 2", "Evicted 0"} {
			if !strings.Contains(rendered, want) {
				t.Fatalf("%dx%d missing %q in filtered review", width, height, want)
			}
		}
		if strings.Count(rendered, ">") != 1 || strings.Contains(rendered, "DETECTED") {
			t.Fatal("resize lost the marker or exposed hidden rows")
		}
		checkAlertSelection(t, v, "KERNEL", 64, 125)
	}
	reviewKey(v, tcell.KeyRune, 'p')
	checkAlertSelection(t, v, "KERNEL", 64, 257)
	if v.paused || v.evicted != 128 || v.missed != 2 || v.count != 0 {
		t.Fatal("filtered resume lost session-wide loss counts")
	}
	reviewKey(v, tcell.KeyRune, 'c')
	checkAlertSelection(t, v, "WAF", 128, 258)
	for i := 1; i <= alertReviewLimit; i++ {
		if v.table.GetCell(i, 0).GetReference().(terminalAlert).number != uint64(130+i) {
			t.Fatal("clearing the filter reordered the pending window")
		}
	}
}

func TestAlertReviewFilterSelectedAddress(t *testing.T) {
	for _, ip := range []string{"192.0.2.33", "2001:db8::33"} {
		t.Run(ip, func(t *testing.T) {
			v := newAlertReview()
			now := time.Unix(1800000000, 0)
			kernel, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC="+ip+" DPT=22", alertPhaseLive, now)
			if !ok || kernel.ip != ip {
				t.Fatal("kernel fixture unavailable")
			}
			waf, ok := wafTerminalRow(`{"action":"DETECTED","ip":"`+ip+`"}`, alertPhaseLive, now)
			if !ok || waf.ip != ip {
				t.Fatal("WAF fixture unavailable")
			}
			other := kernel
			other.ip = "192.0.2.34"
			for _, item := range []terminalAlert{kernel, other, waf} {
				v.receive(item)
			}
			key := func(c rune) { reviewKey(v, tcell.KeyRune, c) }
			key('i')
			checkAlertSelection(t, v, "WAF", 2, 3)
			if !strings.Contains(v.status.GetText(false), "ALL+IP Rows 2/3") {
				t.Fatal("missing address filter")
			}
			key('f')
			checkAlertSelection(t, v, "KERNEL", 1, 1)
			key('i')
			checkAlertSelection(t, v, "KERNEL", 2, 2)
			key('i')
			key('f')
			if v.marker != nil || v.address != other.ip || v.filter != "WAF" {
				t.Fatal("empty intersection selected a row")
			}
			key('i')
			checkAlertSelection(t, v, "WAF", 1, 3)
			key('i')
			key('c')
			checkAlertSelection(t, v, "WAF", 3, 3)
			if v.address != "" || v.filter != "" {
				t.Fatal("filters not cleared together")
			}
			key('i')
			for range alertReviewLimit {
				v.receive(other)
			}
			if v.marker != nil || v.retained != alertReviewLimit {
				t.Fatal("filtered selection survived eviction")
			}
			v.receive(waf)
			checkAlertSelection(t, v, "WAF", 1, alertReviewLimit+4)
		})
	}
}

func TestAlertReviewFilterRejectsMissingAddress(t *testing.T) {
	v := newAlertReview()
	for _, ip := range []string{"", "unavailable", "rejected", "fe80::1%scope"} {
		v.receive(terminalAlert{source: "WAF", ip: ip})
		reviewKey(v, tcell.KeyRune, 'i')
		if v.address != "" || v.paused {
			t.Fatal("unavailable address created a filter")
		}
	}
}

func TestAlertReviewContextFilter(t *testing.T) {
	now := time.Unix(1800000000, 0)
	waf := func(service string) terminalAlert {
		t.Helper()
		item, ok := wafTerminalRow(`{"ip":"2001:db8::8","action":"DETECTED","jail":"`+service+`"}`, alertPhaseLive, now)
		if !ok {
			t.Fatal("invalid WAF fixture")
		}
		return item
	}
	kernel := func(fields string) terminalAlert {
		t.Helper()
		item, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=2001:db8::8 "+fields, alertPhaseLive, now)
		if !ok {
			t.Fatal("invalid kernel fixture")
		}
		return item
	}
	for _, tc := range []struct {
		key                   string
		match, other, invalid terminalAlert
	}{
		{"WAF sshd", waf("sshd"), waf("SSHD"), waf("unavailable")},
		{"KERNEL DROP PORT: 22 PROTO: TCP", kernel("DPT=22 PROTO=TCP"), kernel("PROTO=UDP DPT=22"), kernel("DPT=22x PROTO=TCP")},
		{"KERNEL DROP PROTO: ICMP", kernel("PROTO=ICMP"), kernel("PROTO=ICMPv6"), kernel("PROTO=ICMP PROTO=TCP")},
	} {
		t.Run(tc.key, func(t *testing.T) {
			v := newAlertReview()
			press := func(c rune) { reviewKey(v, tcell.KeyRune, c) }
			differentIP := tc.match
			differentIP.ip = "192.0.2.8"
			for _, row := range []terminalAlert{tc.match, tc.other, tc.invalid, differentIP, tc.match} {
				v.receive(row)
			}
			press('s')
			checkAlertSelection(t, v, tc.match.source, 3, 5)
			reviewKey(v, tcell.KeyHome, 0)
			press('i')
			checkAlertSelection(t, v, tc.match.source, 2, 1)
			if v.contextKey != tc.key || !v.paused || !strings.Contains(v.status.GetText(false), "ALL+IP+CTX") {
				t.Fatal("missing selected context")
			}
			reviewKey(v, tcell.KeyEnter, 0)
			press('n')
			if text := v.detail.GetText(false); !strings.Contains(text, "Filter key: "+tc.key) || !strings.Contains(text, "Session row 5") {
				t.Fatal("detail lost exact filter or receipt")
			}
			v.receive(tc.match)
			v.receive(tc.other)
			press('g')
			v.renderGaps()
			got := strings.Join(strings.Fields(v.health.GetText(false)), " ")
			want := "Pending 1/2 0/0"
			if tc.match.source == "WAF" {
				want = "Pending 0/0 1/2"
			}
			if !strings.Contains(got, want) || strings.Contains(got, tc.key) {
				t.Fatal("wrong filtered gap count or leaked detail", got)
			}
			press('p')
			checkAlertSelection(t, v, tc.match.source, 3, 6)
			press('f')
			if tc.match.source == "KERNEL" {
				press('f')
			}
			if v.marker != nil || v.contextKey != tc.key {
				t.Fatal("incompatible source dropped a filter")
			}
			press('s')
			if v.address != tc.match.ip || v.contextKey != "" || v.filter == "" {
				t.Fatal("removing context from empty intersection changed other filters")
			}
			press('c')
			checkAlertSelection(t, v, tc.other.source, 7, 7)
			press('s')
			press('c')
			if v.contextKey != "" || v.filter != "" || v.address != "" {
				t.Fatal("context remained active after clear")
			}
		})
	}
}

func TestAlertReviewContextRejectsIncompleteFields(t *testing.T) {
	v := newAlertReview()
	reject := func(item terminalAlert) {
		t.Helper()
		v.receive(item)
		reviewKey(v, tcell.KeyRune, 's')
		if item.contextKey != "" || v.contextKey != "" || v.paused {
			t.Fatal("incomplete context entered a filter")
		}
	}
	now := time.Unix(1800000000, 0)
	for _, line := range []string{
		"SYSWARDEN-DROP DPT=22", "[SYSWARDEN-DROP] XDPT=22", "[SYSWARDEN-DROP] DPT=22 DPT=22",
		"[SYSWARDEN-DROP] [CATCH-ALL] DPT=22", "[SYSWARDEN-DROP] DPT=65536",
		"[SYSWARDEN-DROP] DPT=22 PROTO=TCP!", "[SYSWARDEN-DROP] PROTO=TCP DPT=bad",
		"[SYSWARDEN-DROP] DPT=22\x1b[2J", "[SYSWARDEN-DROP]",
	} {
		item, _ := kernelTerminalRow(line, alertPhaseLive, now)
		reject(item)
	}
	for _, line := range []string{`{"jail":"unavailable"}`, `{"jail":"bad label"}`, `{"jail":"\u001b[2J"}`, `{}`, `{`} {
		item, _ := wafTerminalRow(line, alertPhaseLive, now)
		reject(item)
	}
	first, _ := kernelTerminalRow("[CATCH-ALL] DPT=22", alertPhaseLive, now)
	second, _ := kernelTerminalRow("[SYSWARDEN-CATCH] DPT=22", alertPhaseLive, now)
	if first.contextKey == "" || second.contextKey == "" || first.contextKey == second.contextKey {
		t.Fatal("abbreviated display labels merged distinct modules")
	}
}
