//go:build linux

package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func deliverHealth(p *topologyPanel, now time.Time, input, ingress, forward string) {
	r := unknownTopology(now)
	r.Generation, r.Input, r.Ingress, r.forward = 1, input, ingress, forward
	p.deliver(r, now, now)
}

func TestAlertHealthIndependentForwardChanges(t *testing.T) {
	p := newTopologyPanel()
	now := time.Date(2026, 9, 9, 0, 0, 0, 0, time.UTC)
	for _, forward := range []string{"matched", "missing", "missing", "mismatch", "matched"} {
		deliverHealth(p, now, "matched", "matched", forward)
		now = now.Add(time.Second)
	}
	want := topologyHistory{
		"2026-09-09 00:00:04 mismatch -> matched",
		"2026-09-09 00:00:03 missing -> mismatch",
		"2026-09-09 00:00:01 matched -> missing",
	}
	if p.changes != 0 || p.forwardChanges != 3 || p.forwardHistory != want {
		t.Fatal("lost independent forward history before draw", p.forwardHistory)
	}
	for _, ingress := range []string{"matched", "missing", "mismatch", "matched"} {
		deliverHealth(p, now, "mismatch", ingress, "matched")
		now = now.Add(time.Second)
	}
	p.render(now)
	if p.changes != 4 || p.forwardHistory != want || p.forwardChanges != 3 {
		t.Fatal("local changes displaced forwarding evidence")
	}
	local := p.localHistory.lines("Local", p.changes)
	if !strings.Contains(local, "earlier changes omitted") || !strings.Contains(local, "mismatch/missing -> mismatch/mismatch") ||
		strings.Contains(local, "00:00:05") || strings.Contains(p.forwardHistory.lines("Forward", p.forwardChanges), "omitted") {
		t.Fatal("lost local layer detail or misstated retention", local)
	}
}

func TestAlertHealthGapAndRollback(t *testing.T) {
	p := newTopologyPanel()
	base := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	deliverHealth(p, base, "matched", "matched", "missing")
	// A delayed refresh overtakes expiry, then fails before the first draw.
	next := base.Add(topologyAge)
	deliverHealth(p, next, "matched", "matched", "missing")
	later := next.Add(time.Second)
	p.deliver(unknownTopology(later), later, later)
	p.render(later)
	if p.state != "unknown" || p.forwardState != "unknown" ||
		strings.Contains(p.last, "matched") || strings.Contains(p.forwardLast, "missing") {
		t.Fatal("historical state appeared current")
	}
	check := func(history topologyHistory, result string) {
		t.Helper()
		want := topologyHistory{
			"2026-09-09 12:00:31 " + result + " -> unknown",
			"2026-09-09 12:00:30 stale -> " + result,
			"2026-09-09 12:00:30 " + result + " -> stale",
		}
		if history != want {
			t.Fatalf("lost gap or refresh: %v", history)
		}
	}
	check(p.localHistory, "matched/matched")
	check(p.forwardHistory, "missing")
	p.render(later.Add(topologyAge))
	p.render(later.Add(topologyAge))
	if p.changes != 4 || p.forwardChanges != 4 || !strings.HasSuffix(p.localHistory[0], "unknown -> stale") {
		t.Fatal("repeated draw duplicated expiry or obscured failure")
	}
	p.render(base)
	if p.localHistory != (topologyHistory{}) || p.forwardHistory != (topologyHistory{}) ||
		p.changes != 5 || p.forwardChanges != 5 || !strings.Contains(p.localHistory.lines("Local", p.changes), "omitted") {
		t.Fatal("rollback retained timing or erased change counts")
	}
}

func TestAlertHealthDelayedDeliveryAfterDraw(t *testing.T) {
	// Use a real local monotonic reading, then advance both clocks without
	// sleeping. An unrelated redraw can overtake a queued observation.
	base := time.Now()
	p := newTopologyPanel()
	deliverHealth(p, base, "matched", "matched", "matched")
	deliverHealth(p, base.Add(time.Second), "mismatch", "matched", "missing")
	local, forward := p.localHistory[0], p.forwardHistory[0]
	checked := base.Add(2 * time.Second)
	drawn := checked.Add(time.Second)
	p.render(drawn)
	deliverHealth(p, checked, "matched", "matched", "matched")
	p.render(drawn)
	if p.localHistory[1] != local || p.forwardHistory[1] != forward ||
		p.changes != 2 || p.forwardChanges != 2 || p.state != "matched" || p.forwardState != "matched" {
		t.Fatal("a later redraw erased queued changes")
	}
	p.render(checked.Add(topologyAge))
	if p.state != "stale" || p.forwardState != "stale" {
		t.Fatal("delivery time extended the original observation")
	}
	// A reply that already expired in the queue must not count as a
	// recovery even if multiple deliveries are applied in one frame.
	p.render(checked.Add(topologyAge + time.Second))
	deliverHealth(p, checked.Add(time.Second), "matched", "matched", "matched")
	if p.changes != 3 || p.forwardChanges != 3 || p.state != "stale" || p.forwardState != "stale" {
		t.Fatal("an expired queued observation advertised a recovery")
	}
	p.render(drawn)
	deliverHealth(p, checked, "matched", "matched", "matched")
	if p.state != "unknown" || p.forwardState != "unknown" || p.localHistory != (topologyHistory{}) ||
		p.forwardHistory != (topologyHistory{}) {
		t.Fatal("a queued result survived clock invalidation")
	}
	deliverHealth(p, drawn.Add(time.Second), "matched", "matched", "missing")
	if p.state != "matched" || p.forwardState != "missing" {
		t.Fatal("a new probe could not replace the invalidated observation")
	}
	// Wall time alone cannot prove that the queued result predates the draw.
	p.render(drawn.Add(3 * time.Second))
	deliverHealth(p, drawn.Add(2*time.Second).Round(0), "matched", "matched", "matched")
	if p.state != "unknown" || p.forwardState != "unknown" || p.sample.CapturedUnixMS != 0 {
		t.Fatal("ambiguous time ordering exposed a match")
	}
}

func TestAlertHealthNoticeOrderAtSameReceipt(t *testing.T) {
	var pending []alertSourceStatus
	monitor := newAlertSourceMonitor(func(s alertSourceStatus) { pending = append(pending, s) })
	monitor.recordLiveEvent(time.Unix(1800000000, 0))
	monitor.sourceNotice("synthetic notice")
	v := newAlertReview()
	q := newAlertUIQueue(t.Context(), tview.NewApplication())
	view := tview.NewTextView()
	display := q.sourceReporter("WAF", view, &v.lastWAF)
	var out bytes.Buffer
	report := newAlertTextStatusReporter(&out, "WAF")
	// Deliver the equal-receipt updates out of order after the monitor lock.
	for _, s := range []alertSourceStatus{pending[1], pending[0]} {
		display(s)
		report(s)
		(<-q.updates).apply()
	}
	if !strings.Contains(view.GetText(false), "NOTICE") || strings.Contains(view.GetText(false), "synthetic") ||
		strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), "NOTICE") || strings.Contains(out.String(), "synthetic") {
		t.Fatal("an older status hid the source notice or changed its disclosure")
	}
}

func TestAlertHealthReceiptClocks(t *testing.T) {
	v, p := newAlertReview(), newTopologyPanel()
	q := newAlertUIQueue(t.Context(), tview.NewApplication())
	wafStatus, kernelStatus := tview.NewTextView(), tview.NewTextView()
	report := q.sourceReporter("WAF", wafStatus, &v.lastWAF)
	monitor := newAlertSourceMonitor(report)
	reviewKey(v, tcell.KeyRune, 'f')
	reviewKey(v, tcell.KeyRune, 'h')
	base := time.Date(2026, 9, 9, 23, 59, 59, 0, time.UTC)
	v.renderHealth(p, base)
	if !strings.Contains(v.health.GetText(false), "KERNEL none | WAF none") {
		t.Fatal("empty session implied activity")
	}
	waf, ok := wafTerminalRow(`{"timestamp":"2020-01-01T12:00:00Z","action":"DETECTED","payload":"private"}`, alertPhaseLive, base)
	if !ok {
		t.Fatal("synthetic event rejected")
	}
	v.receive(waf)
	monitor.recordLiveEvent(waf.received)
	next := base.Add(time.Second)
	kernel, ok := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=192.0.2.1", alertPhaseLive, next)
	if !ok {
		t.Fatal("synthetic kernel observation rejected")
	}
	v.receive(kernel)
	q.sourceReporter("KERNEL", kernelStatus, &v.lastKernel)(alertSourceStatus{Following: true, LastLiveEvent: next})
	later := next.Add(time.Second)
	notice, ok := wafTerminalRow(`{"payload":"private"`, alertPhaseLive, later)
	if ok {
		t.Fatal("malformed record accepted")
	}
	for range alertReviewLimit {
		v.receive(notice)
	}
	monitor.sourceNotice("private")
	// A concurrent diagnostic snapshot can reach the queue out of order.
	report(alertSourceStatus{Following: true, Notice: "private"})
	for len(q.updates) != 0 {
		(<-q.updates).apply()
	}
	if !strings.Contains(wafStatus.GetText(false), "NOTICE | Last 23:59:59 UTC") ||
		!strings.Contains(kernelStatus.GetText(false), "Last 00:00:00 UTC") {
		t.Fatal("late source diagnostic rewound the latest accepted receipt")
	}
	deliverHealth(p, later, "matched", "matched", "unknown")
	p.render(later)
	v.renderHealth(p, later)
	got := v.health.GetText(false)
	if !strings.Contains(got, "KERNEL 2026-09-10 00:00:00 | WAF 2026-09-09 23:59:59") ||
		!strings.Contains(got, "NFT check start (UTC) 2026-09-10 00:00:01") ||
		v.missed != 2 || v.count != alertReviewLimit || v.marker != nil || v.filter != "KERNEL" {
		t.Fatal("hidden or displaced receipts lost their distinct times", got)
	}
	for _, value := range []string{"private", "192.0.2.1", "2020", "DETECTED"} {
		if strings.Contains(got, value) {
			t.Fatal("health disclosed row content")
		}
	}
	p.render(base)
	v.renderHealth(p, base)
	if !strings.Contains(v.health.GetText(false), "KERNEL clock conflict") {
		t.Fatal("future receipt looked current after clock rollback")
	}
	reviewKey(v, tcell.KeyRune, 'p')
	if page, _ := v.pages.GetFrontPage(); page != "feed" || v.paused || v.count != 0 || v.missed != 2 || v.marker != nil {
		t.Fatal("resume lost filter, gap or empty selection")
	}
}

func TestAlertHealthReturnAndResize(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	v, p := newAlertReview(), newTopologyPanel()
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	for _, state := range []string{"matched", "missing", "mismatch", "matched", "mismatch"} {
		deliverHealth(p, now, state, state, state)
		now = now.Add(time.Second)
	}
	for range 2 {
		v.receive(terminalAlert{received: now, source: "KERNEL", code: "OBSERVATION"})
	}
	reviewKey(v, tcell.KeyRune, 'f')
	reviewKey(v, tcell.KeyUp, 0)
	reviewKey(v, tcell.KeyEnter, 0)
	detail := v.detail.GetText(false)
	reviewKey(v, tcell.KeyRune, 'h')
	v.receive(terminalAlert{received: now, source: "WAF", code: "DETECTED"})
	reviewKey(v, tcell.KeyRune, '?')
	reviewKey(v, tcell.KeyEscape, 0)
	for _, size := range [][2]int{{120, 40}, {80, 24}, {60, 24}, {150, 45}} {
		width, height := size[0], size[1]
		screen.SetSize(width, height)
		screen.Clear()
		p.render(now)
		v.renderHealth(p, now)
		v.pages.SetRect(1, 7, width-2, height-10)
		v.pages.Draw(screen)
		got := alertScreenText(screen)
		for _, line := range strings.Split(v.health.GetText(false), "\n") {
			if !strings.Contains(got, line) {
				t.Fatalf("%dx%d clipped %q\n%s", width, height, line, got)
			}
		}
		if strings.Count(got, "earlier changes omitted") != 2 || !strings.Contains(got, "h/Esc Back") {
			t.Fatal("missing history limits or keyboard help")
		}
	}
	reviewKey(v, tcell.KeyEscape, 0)
	if page, _ := v.pages.GetFrontPage(); page != "detail" || v.detail.GetText(false) != detail || v.count != 1 {
		t.Fatal("health changed detail focus or pending count")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	reviewKey(v, tcell.KeyRune, 'h')
	reviewKey(v, tcell.KeyRune, 'h')
	if page, _ := v.pages.GetFrontPage(); page != "feed" || !v.paused || v.filter != "KERNEL" {
		t.Fatal("health changed filter or resumed without consent")
	}
	checkAlertSelection(t, v, "KERNEL", 2, 1)
}

func TestAlertHealthGapsBySource(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	v, p := newAlertReview(), newTopologyPanel()
	now := time.Unix(1800000000, 0)
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	kernel := terminalAlert{received: now, source: "KERNEL", code: "OBSERVATION", ip: "2001:db8::8"}
	other := kernel
	other.ip = "192.0.2.9"
	waf := terminalAlert{received: now, source: "WAF", code: "DETECTED", ip: kernel.ip, context: "private"}
	notice, ok := wafTerminalRow(`{"payload":"private"`, alertPhaseLive, now)
	if ok {
		t.Fatal("malformed fixture accepted")
	}
	v.receive(waf)
	v.receive(other)
	for range alertReviewLimit - 2 {
		v.receive(waf)
	}
	v.receive(kernel) // Displaces the first WAF row.
	key('f')
	key('i')
	reviewKey(v, tcell.KeyEnter, 0)
	detail := v.detail.GetText(false)
	key('g')
	// Force wraparound in both buffers. The first three pending rows
	// leave before resume, including one malformed WAF notice.
	for _, row := range []terminalAlert{kernel, other, notice} {
		v.receive(row)
	}
	for range alertReviewLimit / 4 {
		for _, row := range []terminalAlert{kernel, waf, other, notice} {
			v.receive(row)
		}
	}
	draw := func(width int, retained, pending, evicted string) {
		t.Helper()
		if page, _ := v.pages.GetFrontPage(); page != "health" || !v.showGaps || !v.paused {
			t.Fatal("gap review lost focus or resumed collection display")
		}
		v.renderHealth(p, now)
		screen.SetSize(width, 24)
		screen.Clear()
		v.pages.SetRect(1, 7, width-2, 14)
		v.pages.Draw(screen)
		got := strings.Join(strings.Fields(alertScreenText(screen)), " ")
		for _, want := range []string{"KERNEL WAF Retained " + retained + " Pending " + pending,
			"KERNEL WAF Missed 2 1 Evicted " + evicted, "Upstream loss is unknown.", "g/Esc Back"} {
			if !strings.Contains(got, want) {
				t.Fatalf("width %d missing %q in %q", width, want, got)
			}
		}
		for _, hidden := range []string{kernel.ip, other.ip, "private", "DETECTED"} {
			if strings.Contains(got, hidden) {
				t.Fatal("gap page exposed row content")
			}
		}
	}
	for _, width := range []int{120, 80, 60} {
		draw(width, "1/2 0/126", "32/64 0/64", "0 1")
	}
	key('h')
	v.renderHealth(p, now)
	if !strings.Contains(v.health.GetText(false), "Health | Drawn") {
		t.Fatal("health unavailable from gap review")
	}
	key('g')
	key('?')
	reviewKey(v, tcell.KeyEscape, 0)
	draw(80, "1/2 0/126", "32/64 0/64", "0 1")
	reviewKey(v, tcell.KeyEscape, 0)
	if page, _ := v.pages.GetFrontPage(); page != "detail" || v.detail.GetText(false) != detail {
		t.Fatal("gap review changed the selected detail")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	checkAlertSelection(t, v, "KERNEL", 1, 129)
	key('c')
	key('g')
	draw(80, "2/2 126/126", "64/64 64/64", "0 1")
	key('p')
	key('g')
	draw(80, "64/64 64/64", "0/0 0/0", "2 127")
	if v.missed != 3 || v.evicted != 129 || v.count != 0 {
		t.Fatal("source counts disagree with session totals")
	}
	key('g')
	checkAlertSelection(t, v, "WAF", 128, 260)
}

func TestAlertHealthGapAddressCounts(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	now := time.Unix(1800000000, 0)
	v := newAlertReview()
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	one, _ := kernelTerminalRow("[SYSWARDEN-DROP] SRC=2001:db8::8 DPT=22", alertPhaseLive, now)
	same, _ := wafTerminalRow(`{"ip":"2001:0db8::8","jail":"service"}`, alertPhaseLive, now)
	other, _ := wafTerminalRow(`{"ip":"192.0.2.9","jail":"service"}`, alertPhaseLive, now)
	absent, _ := wafTerminalRow(`{"jail":"service"}`, alertPhaseLive, now)
	bad, _ := wafTerminalRow(`{`, alertPhaseLive, now)
	for _, row := range []terminalAlert{same, other, absent, bad, one} {
		v.receive(row)
	}
	key('g')
	v.receive(other) // Displaced from the pending window.
	for range alertReviewLimit / 4 {
		for _, row := range []terminalAlert{same, one, absent, bad} {
			v.receive(row)
		}
	}
	check := func(want string) {
		t.Helper()
		if !v.showGaps || !v.paused {
			t.Fatal("gap review lost its paused window")
		}
		v.renderHealth(newTopologyPanel(), now)
		for _, width := range []int{120, 60, 80} {
			screen.SetSize(width, 24)
			screen.Clear()
			v.pages.SetRect(1, 7, width-2, 14)
			v.pages.Draw(screen)
			frame := strings.Join(strings.Fields(alertScreenText(screen)), " ")
			if !strings.Contains(frame, want+" (retained/pending)") || !strings.Contains(frame, "Upstream loss is unknown.") {
				t.Fatalf("width %d missing summary or loss caveat in %s", width, frame)
			}
			for _, hidden := range []string{one.ip, other.ip, "service", "JSON ERROR"} {
				if strings.Contains(frame, hidden) {
					t.Fatal("gap summary disclosed row contents")
				}
			}
		}
	}
	check("Unique IPs 2/1 | No IP rows 2/64")
	key('g')
	checkAlertSelection(t, v, "KERNEL", 5, 5)
	key('i')
	key('g')
	check("Unique IPs 1/1 | No IP rows 0/0")
	key('g')
	key('c')
	key('f')
	key('f')
	reviewKey(v, tcell.KeyHome, 0)
	checkAlertSelection(t, v, "WAF", 4, 1)
	key('s')
	key('g')
	check("Unique IPs 2/1 | No IP rows 1/32")
	key('p')
	key('g')
	check("Unique IPs 1/0 | No IP rows 32/0")
	if v.missed != 1 || v.evicted != 5 || v.count != 0 {
		t.Fatal("summaries changed loss accounting")
	}
}

func TestAlertHealthSharedAddresses(t *testing.T) {
	v := newAlertReview()
	now := time.Unix(1800000000, 0)
	kernel, _ := kernelTerminalRow("[SYSWARDEN-DROP] SRC=2001:db8::8 DPT=22", alertPhaseLive, now)
	waf, _ := wafTerminalRow(`{"ip":"2001:0db8::8","jail":"service"}`, alertPhaseLive, now)
	other, _ := wafTerminalRow(`{"ip":"192.0.2.9","jail":"service"}`, alertPhaseLive, now)
	missing, _ := wafTerminalRow(`{`, alertPhaseLive, now)
	for _, row := range []terminalAlert{kernel, kernel, waf, other, missing} {
		v.receive(row)
	}
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	key('g')
	check := func(want string) {
		t.Helper()
		v.renderHealth(newTopologyPanel(), now)
		page := v.health.GetText(false)
		if !strings.Contains(page, "IPs in both sources "+want+" (retained/pending)") || strings.Contains(page, kernel.ip) || strings.Contains(page, other.ip) {
			t.Fatal("wrong cross-source counts or address disclosure")
		}
	}
	v.receive(kernel)
	check("1/0")
	v.receive(waf)
	v.receive(waf)
	check("1/1")
	for range alertReviewLimit - 1 {
		v.receive(other)
	}
	check("1/0")
	key('g')
	key('f')
	key('g')
	check("0/0")
	key('c')
	key('p')
	key('g')
	check("0/0")
}

func TestAlertSourceStatsRespectWindows(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	now := time.Unix(1800000000, 0)
	v := newAlertReview()
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	kernel := terminalAlert{received: now, source: "KERNEL", ip: "192.0.2.1", contextKey: "private-kernel"}
	waf := terminalAlert{received: now, reported: now.Add(-time.Hour), source: "WAF", ip: "2001:db8::1", contextKey: "private-waf"}
	bad, _ := wafTerminalRow(`{`, alertPhaseLive, now)
	for _, row := range []terminalAlert{kernel, waf, bad, waf} {
		v.receive(row)
	}
	reviewKey(v, tcell.KeyEnter, 0)
	focus, detail := v.selected, v.detail.GetText(false)
	key('o')
	v.receive(bad)
	for range alertReviewLimit / 2 {
		v.receive(kernel)
		v.receive(waf)
	}
	check := func(want ...string) {
		t.Helper()
		if !v.paused || !v.showStats {
			t.Fatal("stats did not pause")
		}
		v.renderHealth(newTopologyPanel(), now)
		for _, width := range []int{60, 80, 120} {
			screen.SetSize(width, 24)
			screen.Clear()
			v.pages.SetRect(1, 7, width-2, 14)
			v.pages.Draw(screen)
			text := strings.Join(strings.Fields(alertScreenText(screen)), " ")
			for _, s := range append(want, "Source times do not prove order or enforcement.") {
				if !strings.Contains(text, s) {
					t.Fatalf("missing %s at %d: %s", s, width, text)
				}
			}
			for _, s := range []string{"private", waf.ip, kernel.ip, "JSON ERROR"} {
				if strings.Contains(text, s) {
					t.Fatal("row disclosed")
				}
			}
		}
	}
	check("KERNEL 1 1 0 0 1 0 WAF 3 0 2 1 2 2", "KERNEL 64 64 0 0 64 0 WAF 64 0 64 0 64 64")
	key('g')
	key('h')
	key('o')
	key('?')
	reviewKey(v, tcell.KeyEscape, 0)
	check("WAF 3 0 2 1 2 2")
	key('o')
	if page, _ := v.pages.GetFrontPage(); page != "detail" || v.selected != focus || v.detail.GetText(false) != detail {
		t.Fatal("detail changed")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	key('i')
	key('o')
	check("KERNEL 0 0 0 0 0 0 WAF 2 0 2 0 2 2")
	key('p')
	key('o')
	check("WAF 64 0 64 0 64 64", "KERNEL 0 0 0 0 0 0 WAF 0 0 0 0 0 0")
	if v.missed != 1 || v.evicted != 4 || v.count != 0 {
		t.Fatal("loss accounting changed")
	}
}

func TestAlertReceiptAgesStayWithinMatchingWindows(t *testing.T) {
	now := time.Unix(1800000000, 999999999)
	v := newAlertReview()
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	add := func(at time.Time, src string) {
		v.receive(terminalAlert{received: at, reported: now.Add(-time.Hour), source: src, ip: "192.0.2.8", contextKey: "private"})
	}
	for _, s := range []int64{0, 59, 60, 299, 300, 3599, 3600, 86399, 86400} {
		add(now.Add(-time.Duration(s)*time.Second), "KERNEL")
	}
	add(now, "WAF")
	add(now.Add(time.Nanosecond), "KERNEL")
	add(time.Time{}, "KERNEL")
	key('f')
	focus := v.selected
	key('m')
	add(now.Add(-time.Minute), "KERNEL")
	add(now, "WAF")
	check := func(want ...string) {
		t.Helper()
		v.renderHealth(newTopologyPanel(), now)
		raw := v.health.GetText(false)
		if !v.showAges || !v.paused || strings.Contains(raw, "private") || strings.Contains(raw, "192.0.2.8") {
			t.Fatal("age scope")
		}
		for _, s := range want {
			if !strings.Contains(strings.Join(strings.Fields(raw), " "), s) {
				t.Fatal("missing", s, raw)
			}
		}
		lines := strings.Split(raw, "\n")
		if len(lines) > 14 {
			t.Fatal("height")
		}
		for _, line := range lines {
			if len(line) > 58 {
				t.Fatal(line)
			}
		}
	}
	check("Under 1m 2 0", "1m to <5m 2 1", "5m to <1h 2 0", "1h to <24h 2 0", "24h or more 1 0", "Clock conflict 2 0")
	key('g')
	key('o')
	key('m')
	for range alertReviewLimit {
		add(now, "KERNEL")
	}
	now = now.Add(time.Minute)
	check("Under 1m 1 0", "1m to <5m 3 128", "Clock conflict 1 0")
	key('m')
	if page, _ := v.pages.GetFrontPage(); page != "feed" || v.selected != focus || !v.paused {
		t.Fatal("selection lost")
	}
}
