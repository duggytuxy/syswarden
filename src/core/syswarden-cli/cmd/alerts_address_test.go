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

func TestAlertAddressHistoryKeepsSelectedReceipt(t *testing.T) {
	v := newAlertReview()
	at := time.Unix(1767225600, 0).UTC()
	for i := range 10 {
		v.receive(terminalAlert{received: at.Add(time.Duration(i) * time.Second), source: "WAF", code: "BANNED", ip: "192.0.2.18", reported: at.Add(-time.Duration(i) * time.Second)})
	}
	v.receive(terminalAlert{received: at, source: "KERNEL", ip: "192.0.2.19", code: "OTHER"})
	v.receive(terminalAlert{received: at.Add(11 * time.Second), source: "KERNEL", ip: "192.0.2.18", code: "DROP"})
	reviewKey(v, tcell.KeyEnter, 0)
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	key('a')
	check := func(expected, marker string) {
		t.Helper()
		text := v.detail.GetText(false)
		if !strings.Contains(text, expected) || !strings.Contains(text, marker) || !strings.Contains(text, "Current enforcement: unverified") ||
			strings.Contains(text, "OTHER") || strings.Contains(text, "PENDING") || strings.Count(text, "2026-01-01") != 7 {
			t.Fatal(text)
		}
	}
	check("11 of 11", "> 2026-01-01 00:00:11")
	v.receive(terminalAlert{received: at, source: "WAF", ip: "192.0.2.18", code: "PENDING"})
	for range 6 {
		key('[')
	}
	check("5 of 11", "> 2026-01-01 00:00:04")
	key(']')
	check("6 of 11", "> 2026-01-01 00:00:05")
	reviewKey(v, tcell.KeyEscape, 0)
	if v.showAddress || !strings.Contains(v.detail.GetText(false), "Session row 6 |") {
		t.Fatal("lost selected receipt")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	key('b')
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	check("6 of 10", "Kernel: 0")
	key('p')
	if v.showAddress || v.paused {
		t.Fatal("history crossed resume")
	}
}

func TestAlertHistoryShowsOnlyReviewedContext(t *testing.T) {
	v := newAlertReview()
	at := time.Unix(1767225620, 0)
	kernel, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=2001:db8::8 PROTO=TCP DPT=443", alertPhaseLive, at)
	if !ok {
		t.Fatal("kernel receipt")
	}
	for range alertReviewLimit + 1 {
		v.receive(kernel)
	}
	for _, line := range []string{
		`{"action":"BANNED","ip":"2001:db8::8","jail":"login","payload":"hidden"}`,
		`{"action":"BANNED","ip":"2001:db8::8","jail":"invalid[red]"}`,
		`{"action":"DETECTED","ip":"2001:db8::8","jail":"other-service"}`,
	} {
		row, ok := wafTerminalRow(line, alertPhaseLive, at)
		if !ok {
			t.Fatal("WAF receipt")
		}
		v.receive(row)
	}
	key := func(r rune) { reviewKey(v, tcell.KeyRune, r) }
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	check := func(expected, excluded []string) {
		t.Helper()
		text := v.detail.GetText(false)
		for _, s := range expected {
			if !strings.Contains(text, s) {
				t.Fatal("missing", s, text)
			}
		}
		for _, s := range excluded {
			if strings.Contains(text, s) {
				t.Fatal("unexpected context", s)
			}
		}
	}
	check([]string{"Session gaps", "login", "unavailable", "DROP PORT: 443 PROTO: TCP", "other-service"}, []string{"invalid", "hidden", "Filters active"})
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('b')
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	check([]string{"Filters active", "login", "WAF bans: 2", "unavailable"}, []string{"other-service", "PROTO", "hidden", "invalid"})
	for _, source := range []string{"WAF", "KERNEL"} {
		item := terminalAlert{source: source, contextKey: source + " unsafe\nfield", context: "private"}
		if item.historyContext() != "unavailable" {
			t.Fatal("unreviewed context displayed")
		}
	}
}

func TestAlertHistoryJumpsWithinExactAddressContext(t *testing.T) {
	v := newAlertReview()
	at := time.Unix(1767225620, 0)
	kernel := func(fields string) terminalAlert {
		t.Helper()
		row, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] "+fields, alertPhaseLive, at)
		if !ok {
			t.Fatal("kernel receipt")
		}
		return row
	}
	waf := func(line string) terminalAlert {
		t.Helper()
		row, ok := wafTerminalRow(line, alertPhaseLive, at)
		if !ok {
			t.Fatal("WAF receipt")
		}
		return row
	}
	tcp := kernel("SRC=2001:db8::8 PROTO=TCP DPT=443")
	ban := waf(`{"action":"BANNED","ip":"2001:db8::8","jail":"login"}`)
	for _, r := range []terminalAlert{
		tcp,
		ban,
		kernel("SRC=2001:db8::8 PROTO=UDP DPT=443"),
		kernel("SRC=2001:db8::9 PROTO=TCP DPT=443"),
		kernel("SRC=2001:db8::8 PROTO=TCP PROTO=UDP DPT=443"),
		waf(`{"action":"DETECTED","ip":"2001:db8::8","jail":"login"}`),
		waf(`{"action":"BANNED","ip":"2001:db8::8","jail":"other"}`),
		ban,
		tcp,
	} {
		v.receive(r)
	}
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	v.receive(tcp)
	check := func(number uint64, position string) {
		t.Helper()
		text := v.detail.GetText(false)
		if !v.paused || !v.showAddress || v.count != 1 || v.selected != number ||
			!strings.Contains(text, "Current enforcement: unverified") ||
			(position == "" && strings.Contains(text, "Same IP and context")) ||
			(position != "" && !strings.Contains(text, "Same IP and context: "+position)) {
			t.Fatal(v.selected, text)
		}
	}
	check(9, "2 of 2")
	key('{')
	key('{')
	check(1, "1 of 2")
	key('}')
	key('}')
	check(9, "2 of 2")
	key('[')
	check(8, "3 of 3")
	key('{')
	check(6, "2 of 3")
	key('[')
	key('{')
	key('}')
	check(5, "")
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('b')
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	key('{')
	check(2, "1 of 2")
	key('}')
	check(8, "2 of 2")
}

func TestAlertHistoryJumpsBetweenVisibleWAFBanReports(t *testing.T) {
	v := newAlertReview()
	at := time.Unix(1767225620, 0).UTC()
	waf := func(line string) terminalAlert {
		t.Helper()
		item, ok := wafTerminalRow(line, alertPhaseLive, at)
		if !ok {
			t.Fatal("invalid receipt fixture")
		}
		return item
	}
	ban := waf(`{"action":"BANNED","ip":"2001:db8::8","jail":"login","payload":"hidden"}`)
	for _, row := range []terminalAlert{
		ban,
		waf(`{"action":"SIMULATED-BAN","ip":"2001:db8::8","jail":"login"}`),
		waf(`{"action":"BANNED","ip":"2001:db8::8","ip":"2001:db8::8"}`),
		waf(`{"action":"BANNED","ip":"2001:db8::9","jail":"login"}`),
		waf(`{"action":"SHADOW-ALERT","ip":"2001:db8::8","jail":"login"}`),
		{source: "KERNEL", received: at, ip: ban.ip, code: "BANNED"},
		waf(`{"action":"DETECTED","ip":"2001:db8::8","jail":"login"}`),
		waf(`{"action":"BANNED","ip":"2001:db8:0::8","jail":"other"}`),
		waf(`{"action":"ALLOWED","ip":"2001:db8::8","jail":"login"}`),
	} {
		v.receive(row)
	}
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	key('i')
	reviewKey(v, tcell.KeyEnter, 0)
	for range alertReviewLimit + 1 {
		v.receive(ban)
	}
	key('<')
	if v.selected != 8 || !strings.Contains(v.detail.GetText(false), "WAF reported a ban") {
		t.Fatal("wrong reported ban from detail")
	}
	key('a')
	key('<')
	key('<')
	if v.selected != 1 || !v.showAddress || !strings.Contains(v.detail.GetText(false), "Ban report 1 of 2") {
		t.Fatal("jump crossed the first visible report")
	}
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	for _, size := range [][2]int{{120, 40}, {80, 24}} {
		screen.SetSize(size[0], size[1])
		v.pages.SetRect(1, 7, size[0]-2, size[1]-10)
		v.pages.Draw(screen)
		got := alertScreenText(screen)
		for _, label := range []string{"Ban report 1 of 2", "Current enforcement: unverified", "Session gaps", "Filters active",
			"SIMULATED-BAN", "SHADOW-ALERT", "Same IP and context", "< > WAF bans", "Receipt order only"} {
			if !strings.Contains(got, label) || strings.Contains(got, "hidden") {
				t.Fatal(label, got)
			}
		}
	}
	key('>')
	key('>')
	if v.selected != 8 || !v.paused || !v.showAddress || v.missed != 1 || v.count != alertReviewLimit ||
		v.address != ban.ip || v.table.GetRowCount() != 8 || !strings.Contains(v.detail.GetText(false), "Ban report 2 of 2") {
		t.Fatal("jump changed the frozen view or used pending arrivals")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('s')
	reviewKey(v, tcell.KeyEnter, 0)
	key('<')
	if v.selected != 8 || !strings.Contains(v.detail.GetText(false), "WAF bans: 1") {
		t.Fatal("jump crossed the service filter")
	}
}

func TestAlertHistoryKeepsLongKernelKeysAndBanShortcutsVisible(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(80, 24)
	v := newAlertReview()
	module := strings.Repeat("X", 32)
	k, ok := kernelTerminalRow("kernel: [SYSWARDEN-"+module+"] SRC=2001:db8::8 PROTO=TCP DPT=65535", alertPhaseLive, time.Unix(1, 0))
	if !ok || k.historyContext() != module+" PORT: 65535 PROTO: TCP" {
		t.Fatal("unexpected context")
	}
	for range 8 {
		v.receive(k)
	}
	reviewKey(v, tcell.KeyEnter, 0)
	reviewKey(v, tcell.KeyRune, 'a')
	v.pages.SetRect(1, 7, 78, 14)
	v.pages.Draw(screen)
	got := alertScreenText(screen)
	for _, s := range []string{"Visible receipts 6 to 8", module, "PROTO: TCP", "< > WAF bans", "Current enforcement: unverified"} {
		if !strings.Contains(got, s) {
			t.Fatal(s, got)
		}
	}
}

func TestAlertAddressTimesUseOnlyPriorVisibleReceipts(t *testing.T) {
	v := newAlertReview()
	start := time.Unix(1767225600, 0).UTC()
	ban, ok := wafTerminalRow(`{"action":"BANNED","ip":"2001:db8::8","jail":"login","timestamp":"2026-01-01T01:00:00+01:00"}`, alertPhaseLive, start)
	if !ok {
		t.Fatal("ban fixture")
	}
	v.receive(ban)
	other := ban
	other.ip, other.received = "2001:db8::9", start.Add(5*time.Second)
	v.receive(other)
	other = ban
	other.received, other.contextKey = start.Add(7*time.Second), "WAF http"
	v.receive(other)
	drift, ok := wafTerminalRow(`{"action":"COMPLIANCE-DRIFT","ip":"2001:db8::8","jail":"login","payload":"hidden","timestamp":"2025-12-31T23:59:58Z"}`, alertPhaseLive, start.Add(10*time.Second))
	if !ok {
		t.Fatal("drift fixture")
	}
	v.receive(drift)
	for _, offset := range []time.Duration{10*time.Second + time.Millisecond, 10*time.Second + time.Millisecond, 9 * time.Second, 25 * time.Hour} {
		ban.received = start.Add(offset)
		v.receive(ban)
	}
	v.receive(terminalAlert{received: start.Add(25*time.Hour + time.Second), source: "KERNEL", code: "OBSERVATION", ip: ban.ip})
	ban.received = start.Add(25*time.Hour + 3*time.Second)
	v.receive(ban)
	key := func(r rune) { reviewKey(v, tcell.KeyRune, r) }
	show := func() {
		reviewKey(v, tcell.KeyEnter, 0)
		key('a')
		key('t')
	}
	show()
	for range alertReviewLimit + 1 {
		v.receive(ban)
	}
	key('?')
	reviewKey(v, tcell.KeyEscape, 0)
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	for _, size := range [][2]int{{120, 40}, {80, 24}} {
		screen.SetSize(size[0], size[1])
		screen.Clear()
		v.pages.SetRect(1, 7, size[0]-2, size[1]-10)
		v.pages.Draw(screen)
		got := alertScreenText(screen)
		for _, label := range []string{"Visible receipts 3 to 9", "Reported UTC", "Since prior", "2025-12-31 23:59:58 3s",
			"COMPLIANCE-DRIFT", "under 1s", "00:00:00 0s", "earlier", "over 24h", "unavailable", "> 2026-01-02 01:00:03",
			"Current enforcement: unverified", "t Context", "Receipt order only"} {
			if !strings.Contains(got, label) || strings.Contains(got, "hidden") {
				t.Fatal(label, got)
			}
		}
	}
	key('<')
	if v.selected != 8 || !v.showAddressTimes || v.count != alertReviewLimit || v.missed != 1 {
		t.Fatal("time view changed the selection or pending queue")
	}
	key('>')
	key('t')
	if !strings.Contains(v.detail.GetText(false), "t Times") || v.showAddressTimes || v.selected != 10 {
		t.Fatal("context toggle lost the selected receipt")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('s')
	show()
	if got := v.detail.GetText(false); !strings.Contains(got, "2025-12-31 23:59:58 10s") ||
		!strings.Contains(got, "first") || !strings.Contains(got, "Filters active") || strings.Contains(got, "KERNEL") {
		t.Fatal("interval crossed the service or address filter", got)
	}
	key('p')
	if v.showAddressTimes || v.showAddress || v.paused {
		t.Fatal("retained timing after resume")
	}
}

func TestAlertHistorySeparatesVisibleSimulationAndShadowCounts(t *testing.T) {
	v := newAlertReview()
	at := time.Unix(1767225620, 0)
	waf := func(line string) terminalAlert {
		t.Helper()
		item, ok := wafTerminalRow(line, alertPhaseLive, at)
		if !ok {
			t.Fatal("invalid fixture")
		}
		return item
	}
	simulation := waf(`{"action":"SIMULATED-BAN","ip":"2001:db8::8","jail":"login"}`)
	for _, row := range []terminalAlert{
		simulation, simulation,
		waf(`{"action":"SHADOW-ALERT","ip":"2001:db8:0::8","jail":"login"}`),
		waf(`{"action":"DETECTED","ip":"2001:db8::8"}`),
		waf(`{"action":"UNKNOWN","ip":"2001:db8::8"}`),
		waf(`{"action":"ALLOWED","ip":"2001:db8::8"}`),
		waf(`{"action":"SHADOW-ALERT","ip":"2001:db8::9"}`),
		waf(`{"action":"BANNED","action":"SIMULATED-BAN","ip":"2001:db8::8"}`),
		{source: "KERNEL", code: "OBSERVATION", received: at, ip: simulation.ip},
		waf(`{"action":"BANNED","ip":"2001:db8::8","jail":"login"}`),
	} {
		v.receive(row)
	}
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	show := func() {
		reviewKey(v, tcell.KeyEnter, 0)
		key('a')
	}
	show()
	for range alertReviewLimit + 1 {
		v.receive(simulation)
	}
	key('[')
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(80, 24)
	check := func(counts string) {
		t.Helper()
		screen.Clear()
		v.pages.SetRect(1, 7, 78, 14)
		v.pages.Draw(screen)
		got := alertScreenText(screen)
		for _, label := range []string{counts, "Session gaps", "Current enforcement: unverified", "Receipt order only"} {
			if !strings.Contains(got, label) {
				t.Fatal(label, got)
			}
		}
	}
	check("WAF bans: 1 | Simulated: 2 | Shadow: 1 | Other WAF: 3 | Kernel: 1")
	key('>')
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('s')
	show()
	check("WAF bans: 1 | Simulated: 2 | Shadow: 1 | Other WAF: 0 | Kernel: 0")
	if v.selected != 10 || v.count != alertReviewLimit || v.missed != 1 || !v.paused {
		t.Fatal("history crossed the frozen selection")
	}
}

func TestAlertAddressReviewGroupsOnlyVisibleReceiptsAfterBan(t *testing.T) {
	v := newAlertReview()
	at := time.Unix(1767225620, 0).UTC()
	waf := func(code, service string) terminalAlert {
		t.Helper()
		r, ok := wafTerminalRow(`{"action":"`+code+`","ip":"2001:db8::8","jail":"`+service+`","payload":"hidden"}`, alertPhaseLive, at)
		if !ok {
			t.Fatal("invalid fixture")
		}
		return r
	}
	ban := waf("BANNED", "login")
	other := ban
	other.ip = "2001:db8::9"
	kernel, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=2001:db8::8 PROTO=TCP DPT=443", alertPhaseLive, at)
	if !ok {
		t.Fatal("kernel receipt")
	}
	for i, receipt := range []terminalAlert{
		waf("DETECTED", "login"), ban, waf("ALLOWED", "login"), other,
		waf("SIMULATED-BAN", "other"), waf("SHADOW-ALERT", "login"), kernel,
		waf("DETECTED", "login"), waf("UNKNOWN", "login"),
		waf("BANNED", "bad[red]"), waf("DETECTED", "login"),
	} {
		// Inverted source times must not regroup the receipts.
		receipt.reported = at.Add(-time.Duration(i) * time.Second)
		v.receive(receipt)
	}
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	key('i')
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	key('t')
	key('r')
	check := func(row uint64, labels ...string) {
		t.Helper()
		got := v.detail.GetText(false)
		if v.selected != row || !v.showBanReview || !v.paused || !v.showAddress || v.address != ban.ip ||
			strings.Contains(got, "hidden") || strings.Contains(got, "bad[") || strings.Contains(got, other.ip) {
			t.Fatal("unsafe or changed selection", got)
		}
		for _, label := range append(labels, "Current enforcement: unverified", "Receipt order only", "Filters active") {
			if !strings.Contains(got, label) {
				t.Fatal(label, got)
			}
		}
	}
	check(11, "Ban report 2 of 2", "Reported service: unavailable", "Later receipts for this IP: 1 through the end", "WAF detected: 1")
	for range alertReviewLimit + 1 {
		v.receive(ban)
	}
	key('<')
	key('<')
	check(2, "Ban report 1 of 2", "Reported service: login", "Later receipts for this IP: 6 before the next",
		"WAF detected: 1 | Allowed: 1 | Simulated: 1 | Shadow: 1", "Other WAF: 1 | Kernel: 1", "Session gaps")
	key(']')
	check(3, "Ban report 1 of 2", "Selected session row 3 | WAF ALLOWED")
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(80, 24)
	v.pages.SetRect(1, 7, 78, 14)
	v.pages.Draw(screen)
	for _, label := range []string{"WAF ban review", "Ban report 1 of 2", "Other WAF: 1 | Kernel: 1", "Session gaps", "r History", "Expiry and removal are unknown."} {
		if got := alertScreenText(screen); !strings.Contains(got, label) {
			t.Fatal(label, got)
		}
	}
	key('[')
	key('[')
	check(1, "No visible ban report", "Press >")
	key('>')
	key('r')
	if !v.showAddressTimes || v.selected != 2 || !strings.Contains(v.detail.GetText(false), "Since prior") {
		t.Fatal("lost the original history columns")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('s')
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	key('r')
	check(2, "Ban report 1 of 1", "Later receipts for this IP: 5 through the end", "WAF detected: 2", "Kernel: 0")
	if v.count != alertReviewLimit || v.missed != 1 {
		t.Fatal("pending receipts changed")
	}
	key('p')
	if v.showBanReview || v.showAddress || v.paused {
		t.Fatal("resumed with a retained review")
	}
}

func TestAlertAddressHistoryKeepsControlsAtTableEdges(t *testing.T) {
	for _, mode := range []string{"a", "at", "ar"} {
		v := newAlertReview()
		item, ok := wafTerminalRow(`{"action":"BANNED","ip":"2001:db8::8","jail":"login"}`, alertPhaseLive, time.Unix(1767225620, 0))
		if !ok {
			t.Fatal("invalid fixture")
		}
		v.receive(item)
		v.receive(item)
		key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
		reviewKey(v, tcell.KeyEnter, 0)
		for _, k := range mode {
			key(k)
		}
		check := func(k rune, selected uint64) {
			t.Helper()
			before := v.detail.GetText(false)
			key(k)
			if !v.showAddress || !v.paused || v.showAddressTimes != (mode == "at") || v.showBanReview != (mode == "ar") ||
				v.selected != selected || v.detail.GetText(false) != before {
				t.Fatal("invalid step displaced the selected history", mode, selected)
			}
		}
		check('n', 2)
		key('[')
		check('b', 1)
		reviewKey(v, tcell.KeyEscape, 0)
		page, _ := v.pages.GetFrontPage()
		if page != "detail" || v.showAddress || v.showAddressTimes || v.showBanReview || !strings.Contains(v.detail.GetText(false), "Session row 1") {
			t.Fatal("escape lost the selected detail", mode)
		}
		key('n')
		if v.selected != 2 || !strings.Contains(v.detail.GetText(false), "Session row 2") {
			t.Fatal("valid step failed", mode)
		}
	}
}

func TestAlertBanReviewStepsThroughReportedService(t *testing.T) {
	v := newAlertReview()
	when := time.Unix(1767225620, 0).UTC()
	service := strings.Repeat("x", 31) + "1"
	waf := func(code, name string) terminalAlert {
		t.Helper()
		item, ok := wafTerminalRow(`{"action":"`+code+`","ip":"2001:db8::8","jail":"`+name+`"}`, alertPhaseLive, when)
		if !ok {
			t.Fatal("invalid receipt")
		}
		return item
	}
	other := waf("ALLOWED", service)
	other.ip = "2001:db8::9"
	kernel, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=2001:db8::8 PROTO=TCP DPT=443", alertPhaseLive, when)
	if !ok {
		t.Fatal("invalid kernel receipt")
	}
	for _, row := range []terminalAlert{
		waf("DETECTED", service), waf("BANNED", service), waf("ALLOWED", strings.Repeat("x", 31)+"2"),
		kernel, waf("DETECTED", service), other, waf("ALLOWED", ""), waf("SIMULATED-BAN", service),
		waf("BANNED", "another"), waf("ALLOWED", service), waf("BANNED", ""), waf("ALLOWED", ""),
	} {
		v.receive(row)
	}
	v.table.Select(3, 0)
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	key('i')
	open := func() {
		reviewKey(v, tcell.KeyEnter, 0)
		key('a')
		key('r')
	}
	open()
	for range alertReviewLimit + 1 {
		v.receive(waf("DETECTED", service))
	}
	step := func(k rune, row uint64, label string) {
		t.Helper()
		key(k)
		text := v.detail.GetText(false)
		if !v.paused || !v.showBanReview || v.selected != row || v.count != alertReviewLimit || v.missed != 1 ||
			!strings.Contains(text, label) || !strings.Contains(text, "Current enforcement: unverified.") {
			t.Fatal("changed the frozen interval", k, row, text)
		}
	}
	step(')', 5, "Match 1 of 2")
	step(')', 8, "Match 2 of 2")
	step(')', 8, "SIMULATED-BAN")
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
		screen.SetSize(size[0], size[1])
		v.pages.SetRect(1, 7, size[0]-2, size[1]-10)
		v.pages.Draw(screen)
		text := alertScreenText(screen)
		for _, label := range []string{service + " | Match 2 of 2", "( ) Same service", "Filters active", "Session gaps", "p Resume"} {
			if !strings.Contains(text, label) {
				t.Fatal("missing", label, text)
			}
		}
	}
	step('(', 5, "Match 1 of 2")
	step('(', 5, "DETECTED")
	step('>', 9, "Reported service: another")
	step(')', 9, "WAF service: 0 same")
	step('>', 11, "Reported service: unavailable")
	step(')', 11, "1 unknown")
	if strings.Contains(v.detail.GetText(false), "( ) Same service") {
		t.Fatal("offered a jump to an unknown service")
	}
	step('<', 9, "Reported service: another")
	step('<', 2, "Reported service: "+service)
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('s')
	open()
	// Filtering hides the later report and extends this visible interval.
	step(')', 5, "Match 1 of 3")
	step(')', 8, "Match 2 of 3")
	step(')', 10, "Match 3 of 3")
	key('r')
	if !strings.Contains(v.detail.GetText(false), "Address history") || v.selected != 10 {
		t.Fatal("lost the matching receipt on return")
	}
}

func TestAlertBanReviewComparesExactServices(t *testing.T) {
	v := newAlertReview()
	when := time.Unix(1767225620, 0).UTC()
	waf := func(code, service string) terminalAlert {
		t.Helper()
		r, ok := wafTerminalRow(`{"action":"`+code+`","ip":"2001:db8::8","jail":"`+service+`"}`, alertPhaseLive, when)
		if !ok {
			t.Fatal("invalid fixture")
		}
		return r
	}
	service := strings.Repeat("s", 31)
	ban := waf("BANNED", service+"1")
	kernel, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=2001:db8::8 PROTO=TCP DPT=443", alertPhaseLive, when)
	if !ok {
		t.Fatal("invalid fixture")
	}
	for _, item := range []terminalAlert{ban, waf("ALLOWED", service+"2"), waf("DETECTED", service+"1"),
		waf("SIMULATED-BAN", service+"1"), waf("SHADOW-ALERT", "bad[red]"), kernel,
		waf("BANNED", ""), waf("DETECTED", ""), waf("DETECTED", service+"1")} {
		v.receive(item)
	}
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	key('i')
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	key('r')
	check := func(row uint64, labels ...string) {
		t.Helper()
		got := v.detail.GetText(false)
		if !v.paused || !v.showBanReview || v.selected != row || strings.Contains(got, "bad[") {
			t.Fatal("selection or context disclosure", got)
		}
		for _, label := range append(labels, "Current enforcement: unverified.", "Expiry and removal are unknown.", "r History") {
			if !strings.Contains(got, label) {
				t.Fatal(label, got)
			}
		}
	}
	check(9, "Reported service: unavailable", "WAF service: 0 same | 0 other | 2 unknown")
	for range alertReviewLimit + 1 {
		v.receive(ban)
	}
	key('<')
	key('<')
	key(']')
	check(2, "WAF service: 2 same | 1 other | 1 unknown", "Kernel: 1", "Session gaps")
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
		screen.SetSize(size[0], size[1])
		v.pages.SetRect(1, 7, size[0]-2, size[1]-10)
		v.pages.Draw(screen)
		got := alertScreenText(screen)
		for _, label := range []string{"WAF service: 2 same | 1 other | 1 unknown", "Filters active", "Session gaps", "p Resume"} {
			if !strings.Contains(got, label) {
				t.Fatal(label, got)
			}
		}
	}
	key('[')
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('s')
	reviewKey(v, tcell.KeyEnter, 0)
	key('a')
	key('r')
	check(1, "WAF service: 3 same | 0 other | 0 unknown", "Kernel: 0")
}

func TestAlertBanReviewMeasuresSelectedReceipt(t *testing.T) {
	v := newAlertReview()
	start := time.Unix(1767225600, 0).UTC()
	waf := func(code, service string, received time.Time) terminalAlert {
		t.Helper()
		r, ok := wafTerminalRow(`{"action":"`+code+`","ip":"2001:db8:1234:5678:9abc:def0:1111:2222","jail":"`+service+`","timestamp":"2025-12-31T23:59:58Z"}`, alertPhaseLive, received)
		if !ok {
			t.Fatal("invalid receipt")
		}
		return r
	}
	ban := waf("BANNED", "login", start)
	for _, item := range []terminalAlert{
		waf("DETECTED", "login", start), ban, waf("ALLOWED", "login", start.Add(time.Nanosecond)),
		waf("SIMULATED-BAN", "other", start.Add(-time.Second)),
		waf("ALLOWED", "", time.Time{}), waf("BANNED", "other", start.Add(5*time.Second)),
		waf("ALLOWED", "login", start.Add(12*time.Second)),
		{source: "KERNEL", code: "OBSERVATION", ip: ban.ip, received: start.Add(25 * time.Hour)},
	} {
		v.receive(item)
	}
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	open := func() {
		reviewKey(v, tcell.KeyEnter, 0)
		key('a')
		key('r')
	}
	key('i')
	open()
	key('?')
	for range alertReviewLimit {
		v.receive(ban)
	}
	if strings.Contains(v.detail.GetText(false), "Session gaps") {
		t.Fatal("full pending queue reported as a gap")
	}
	v.receive(ban)
	if page, _ := v.pages.GetFrontPage(); page != "help" || !strings.Contains(v.detail.GetText(false), "Session gaps") {
		t.Fatal("first overflow changed focus or left a stale warning")
	}
	key('?')
	check := func(row uint64, interval, service string) {
		t.Helper()
		got := v.detail.GetText(false)
		if !v.paused || v.selected != row || v.count != alertReviewLimit || v.missed != 1 ||
			strings.Contains(got, "To selected receipt:") != (interval != "") ||
			interval != "" && !strings.Contains(got, "To selected receipt: "+interval) ||
			strings.Contains(got, "Selected service:") != (service != "") ||
			service != "" && !strings.Contains(got, "Selected service: "+service) {
			t.Fatal("incorrect interval or selected service", got)
		}
	}
	check(8, "over 24h", "")
	key('[')
	check(7, "7s", "other")
	key('[')
	check(6, "", "")
	key('[')
	check(5, "unavailable", "unknown")
	key('[')
	check(4, "clock reversed", "other")
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
		screen.SetSize(size[0], size[1])
		screen.Clear()
		v.pages.SetRect(1, 7, size[0]-2, size[1]-10)
		v.pages.Draw(screen)
		got := alertScreenText(screen)
		for _, label := range []string{"Selected service: other", "To selected receipt: clock reversed", "Filters active", "Session gaps", "Expiry and removal are unknown.", "p Resume"} {
			if !strings.Contains(got, label) {
				t.Fatal(label, got)
			}
		}
	}
	key('(')
	check(3, "under 1s", "same")
	key('[')
	check(2, "", "")
	key('[')
	check(1, "", "")
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	key('s')
	open()
	key('>')
	key(')')
	key(')')
	// Filtering hides the second report. Row seven now follows row two.
	check(7, "12s", "same")
}

func serviceReviewFixture(t *testing.T) (*alertReview, terminalAlert) {
	t.Helper()
	v := newAlertReview()
	now := time.Unix(1767225600, 0).UTC()
	var pending terminalAlert
	for i, entry := range [][2]string{
		{"ALLOWED", "login"}, {"BANNED", "login"}, {"ALLOWED", "other"}, {"SIMULATED-BAN", "login"},
		{"DETECTED", "login"}, {"ALLOWED", "login"}, {"DETECTED", ""}, {"SHADOW-ALERT", "login"},
		{"DETECTED", "login"}, {"ALLOWED", "login"}, {"BANNED", "other"}, {"ALLOWED", "login"},
	} {
		item, ok := wafTerminalRow(`{"ip":"2001:db8::8","jail":"`+entry[1]+`","action":"`+entry[0]+`"}`, alertPhaseLive, now.Add(time.Duration(i)*time.Second))
		if !ok {
			t.Fatal("bad receipt")
		}
		v.receive(item)
		pending = item
	}
	v.table.Select(2, 0)
	reviewKey(v, tcell.KeyRune, 'i')
	reviewKey(v, tcell.KeyEnter, 0)
	reviewKey(v, tcell.KeyRune, 'a')
	reviewKey(v, tcell.KeyRune, 'r')
	return v, pending
}

func TestAlertBanReviewFindsAllowedAndDetectedForService(t *testing.T) {
	v, pending := serviceReviewFixture(t)
	for range alertReviewLimit + 1 {
		v.receive(pending)
	}
	step := func(key rune, row uint64) {
		t.Helper()
		reviewKey(v, tcell.KeyRune, key)
		if !v.paused || !v.showBanReview || v.selected != row || v.count != alertReviewLimit || v.missed != 1 {
			t.Fatal("wrong receipt", key, row, v.detail.GetText(false))
		}
	}
	step('U', 2)
	step('d', 5)
	step('u', 6)
	step('u', 10)
	step('u', 10)
	step('D', 9)
	step('D', 5)
	step('D', 5)
	step('d', 9)
	step('U', 6)
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
		screen.SetSize(size[0], size[1])
		screen.Clear()
		v.pages.SetRect(1, 7, size[0]-2, size[1]-10)
		v.pages.Draw(screen)
		text := alertScreenText(screen)
		for _, label := range []string{"Same service  u/U Allowed 2  d/D Detected 2", "WAF detected: 3 | Allowed: 3",
			"Selected session row 6", "Current enforcement: unverified.", "Session gaps", "Filters active", "p Resume"} {
			if !strings.Contains(text, label) {
				t.Fatal("missing", label, text)
			}
		}
	}
	step('>', 11)
	step('u', 11)
	if strings.Contains(v.detail.GetText(false), "u/U") {
		t.Fatal("advertised a jump without a match")
	}
	step('<', 2)
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyRune, 's')
	reviewKey(v, tcell.KeyEnter, 0)
	reviewKey(v, tcell.KeyRune, 'a')
	reviewKey(v, tcell.KeyRune, 'r')
	step('u', 6)
	step('u', 10)
	step('u', 12)
	if !strings.Contains(v.detail.GetText(false), "u/U Allowed 3") {
		t.Fatal("did not recompute the filtered interval")
	}
}
