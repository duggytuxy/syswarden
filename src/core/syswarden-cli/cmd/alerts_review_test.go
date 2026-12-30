package cmd

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func reviewKey(v *alertReview, key tcell.Key, ch rune) {
	event := tcell.NewEventKey(key, ch, tcell.ModNone)
	if next := v.key(event); next != nil {
		_, page := v.pages.GetFrontPage()
		page.InputHandler()(next, nil)
	}
}

func TestAlertReviewPinsSelectionAndDisclosesOverflow(t *testing.T) {
	v := newAlertReview()
	now := time.Date(2026, 9, 9, 12, 30, 0, 0, time.UTC)
	item, ok := wafTerminalRow(`{"action":"SHADOW-ALERT","timestamp":"2026-09-09T12:29:58Z","ip":"192.0.2.8","jail":"L3-PORTSCAN"}`, alertPhaseLive, now)
	if !ok {
		t.Fatal("synthetic event rejected")
	}
	// Repeated, identical events must remain individually selectable.
	for range alertReviewLimit + 3 {
		v.receive(item)
	}
	if v.table.GetRowCount() != alertReviewLimit+1 || v.evicted != 3 {
		t.Fatal("live window exceeded its limit or lost eviction counts")
	}
	reviewKey(v, tcell.KeyRune, 'k')
	reviewKey(v, tcell.KeyEnter, 0)
	detail := v.detail.GetText(false)
	for _, want := range []string{
		fmt.Sprintf("Session row %d", alertReviewLimit+2), "SHADOW-ALERT",
		"Received: 2026-09-09T12:30:00Z", "Reported event time: 2026-09-09T12:29:58Z",
		"unverified",
	} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q in %q", want, detail)
		}
	}
	reviewKey(v, tcell.KeyRune, '?')
	for range 2*alertReviewLimit + 7 {
		v.receive(item)
	}
	if page, _ := v.pages.GetFrontPage(); page != "help" {
		t.Fatal("arrival interrupted help")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	if page, _ := v.pages.GetFrontPage(); page != "detail" || v.detail.GetText(false) != detail {
		t.Fatal("selection changed during help or pending overflow")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	if selected, _ := v.table.GetSelection(); selected != alertReviewLimit-1 || v.marker.Text != ">" {
		t.Fatal("return did not restore the selected row")
	}
	status := v.status.GetText(false)
	for _, want := range []string{"PAUSED", "Pending 128/128", "Evicted 3", "Missed 135"} {
		if !strings.Contains(status, want) {
			t.Fatalf("status missing %q in %q", want, status)
		}
	}
	reviewKey(v, tcell.KeyRune, 'p')
	if v.paused || v.count != 0 || !strings.Contains(v.status.GetText(false), "Missed 135") {
		t.Fatalf("resume lost gap disclosure: %s", v.status.GetText(false))
	}
	want := v.seen - alertReviewLimit
	for i := 1; i <= alertReviewLimit; i++ {
		want++
		got := v.table.GetCell(i, 0).GetReference().(terminalAlert)
		if got.number != want {
			t.Fatalf("resumed row %d is out of receipt order", i)
		}
	}
	if selected, _ := v.table.GetSelection(); selected != alertReviewLimit {
		t.Fatal("resume did not follow newest row")
	}
}

func TestAlertReviewEmptyPauseAndKeyboard(t *testing.T) {
	v := newAlertReview()
	for _, key := range []tcell.Key{tcell.KeyUp, tcell.KeyDown, tcell.KeyEnter} {
		reviewKey(v, key, 0)
	}
	reviewKey(v, tcell.KeyRune, 'p')
	v.receive(terminalAlert{code: "DETECTED"})
	v.receive(terminalAlert{code: "SIMULATED-BAN"})
	if v.table.GetRowCount() != 1 || v.count != 2 || !v.paused {
		t.Fatal("empty pause moved the display or stopped collection")
	}
	reviewKey(v, tcell.KeyRune, 'p')
	reviewKey(v, tcell.KeyUp, 0)
	if !v.paused || v.marker.GetReference().(terminalAlert).code != "DETECTED" {
		t.Fatal("arrow review did not pause on the previous row")
	}
	reviewKey(v, tcell.KeyRune, 'j')
	reviewKey(v, tcell.KeyEnter, 0)
	if !strings.Contains(v.detail.GetText(false), "SIMULATED-BAN") {
		t.Fatal("next row details unavailable")
	}
	v.receive(terminalAlert{code: "UNKNOWN"})
	reviewKey(v, tcell.KeyRune, 'p')
	if page, _ := v.pages.GetFrontPage(); page != "feed" || v.marker.GetReference().(terminalAlert).code != "UNKNOWN" {
		t.Fatal("resume from details failed")
	}
}

func TestAlertReviewRejectsUnsafeFields(t *testing.T) {
	now := time.Date(2026, 9, 9, 12, 30, 0, 0, time.UTC)
	for _, line := range []string{
		`{"action":"ALLOWED","ip":"192.0.2.10","jail":"sshd","payload":"Accepted publickey for alice from 192.0.2.10"}`,
		`{"action":"COMPLIANCE-DRIFT","ip":"2001:db8::8","payload":"secret"}`,
		`{"action":"BANNED","ip":"[red]secret","jail":"\u001b]52;c;secret\u0007"}`,
		`{"action":"BANNED","ip":"fe80::a%secret","jail":"\u001b[2J\nsecret"}`,
		`{"action":"BANNED","ip":"\u202esecret","jail":"\ufffdsecret"}`,
		`{"action":"secret","ip":"secret","jail":"` + strings.Repeat("x", 4096) + `"}`,
		"{\"action\":\"DETECTED\",\"jail\":\"\xffsecret\"}",
		`{"action":"BANNED","payload":"secret"`,
	} {
		item, ok := wafTerminalRow(line, alertPhaseLive, now)
		if !ok && item.code != "JSON ERROR" {
			t.Fatal("malformed record did not produce a safe diagnostic")
		}
		rendered := item.details()
		for _, bad := range []string{"secret", "alice", "[red]", "\x1b", "\x07", "\u202e", "\ufffd", strings.Repeat("x", 33)} {
			if strings.Contains(rendered, bad) {
				t.Fatalf("unexpected untrusted text in %q", rendered)
			}
		}
	}
	if item, ok := wafTerminalRow(`{"action":"UNRECOGNIZED"}`, alertPhaseLive, now); !ok || item.code != "UNKNOWN" {
		t.Fatal("unrecognized action implied enforcement")
	}
	status := alertTerminalStatus("WAF", alertSourceStatus{Notice: "secret", TerminalError: "\x1b[2Jsecret", LastLiveEvent: now})
	if !strings.Contains(status, "ERROR") || !strings.Contains(status, "12:30:00 UTC") || strings.Contains(status, "secret") {
		t.Fatalf("unexpected source status %q", status)
	}
	kernel, accepted := kernelTerminalRow("kernel: [SYSWARDEN-DROP] SRC=2001:db8::1 DPT=22 PROTO=TCP", alertPhaseLive, now)
	if !accepted || kernel.ip != "2001:db8::1" || kernel.context != "DROP PORT: 22" || kernel.code != "OBSERVATION" || !kernel.reported.IsZero() {
		t.Fatalf("kernel projection = %#v", kernel)
	}
}

func TestAlertReviewKernelSourceRequiresOneCompleteToken(t *testing.T) {
	now := time.Date(2026, 9, 9, 12, 30, 0, 0, time.UTC)
	const prefix = "kernel: [SYSWARDEN-DROP] "
	for _, field := range []string{
		"SRC=fe80::a%zone", "SRC=192.0.2.1/24", "SRC=192.0.2.1secret",
		"SRC=192.0.2.1\x1b[2J", "SRC=192.0.2.1\u00a0hidden", "XSRC=192.0.2.1",
		"SRC=192.0.2.1 SRC=192.0.2.1", "SRC= SRC=192.0.2.1", "SRC=192.0.2.1 SRC=invalid",
	} {
		item, ok := kernelTerminalRow(prefix+field, alertPhaseLive, now)
		if !ok || item.ip != "unavailable" {
			t.Errorf("ambiguous token %q produced %q, accepted %t", field, item.ip, ok)
		}
	}
	item, ok := kernelTerminalRow(prefix+"IN=test\tSRC=192.0.2.1\tDPT=22", alertPhaseLive, now)
	if !ok || item.ip != "192.0.2.1" || !item.received.Equal(now) {
		t.Fatal("complete field or receipt timestamp lost")
	}
	row, ok := parseKernelAlertRow(prefix+"SRC=fe80::a%zone", alertPhaseLive, now)
	if !ok || row.Source != "unavailable" {
		t.Fatal("parser accepted a partial source")
	}
}

func TestAlertReviewResizePreservesFocus(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	v := newAlertReview()
	for range 40 {
		v.receive(terminalAlert{source: "WAF", code: "COMPLIANCE-DRIFT", ip: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", context: "NIS2-AUDIT"})
	}
	for _, size := range [][2]int{{120, 40}, {80, 24}, {150, 45}} {
		width, height := size[0], size[1]
		screen.SetSize(width, height)
		v.pages.SetRect(1, 5, width-2, height-8)
		if width == 120 {
			v.pages.Draw(screen)
			for range 3 {
				reviewKey(v, tcell.KeyUp, 0)
			}
		}
		v.pages.Draw(screen)
		rendered := alertScreenText(screen)
		if strings.Count(rendered, ">") != 1 || !strings.Contains(rendered, "Compliance drift") || v.marker.GetReference().(terminalAlert).number != 37 {
			t.Fatalf("%dx%d lost selection or code\n%s", width, height, rendered)
		}
	}
}

func alertScreenText(screen tcell.Screen) string {
	width, height := screen.Size()
	var rendered strings.Builder
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			ch, _, _ := screen.Get(x, y)
			rendered.WriteString(ch)
		}
		rendered.WriteByte('\n')
	}
	return rendered.String()
}

type alertReviewScreen struct {
	tcell.SimulationScreen
	frames chan string
}

func (screen *alertReviewScreen) Show() {
	screen.SimulationScreen.Show()
	// Capture on the drawing goroutine, never while another frame is changing.
	select {
	case screen.frames <- alertScreenText(screen):
	default:
	}
}

func TestAlertReviewLiveStatusAndCtrlC(t *testing.T) {
	for _, width := range []int{80, 60} {
		t.Run(fmt.Sprintf("%dx24", width), func(t *testing.T) {
			runAlertReviewLiveStatus(t, width)
		})
	}
}

func runAlertReviewLiveStatus(t *testing.T, width int) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	screen := &alertReviewScreen{tcell.NewSimulationScreen("UTF-8"), make(chan string, 16)}
	app := tview.NewApplication().SetScreen(screen)
	screen.SetSize(width, 24)
	more := make(chan struct{})
	kernel := func(ctx context.Context, queue *alertUIQueue, v *alertReview, status *tview.TextView) {
		queue.enqueue(true, func() {
			v.receive(terminalAlert{source: "KERNEL", code: "OBSERVATION"})
			status.SetText(alertTerminalStatus("KERNEL", alertSourceStatus{Following: true}))
		})
		select {
		case <-ctx.Done():
			return
		case <-more:
			queue.enqueue(true, func() {
				for range alertReviewLimit + 2 {
					v.receive(terminalAlert{source: "KERNEL", code: "OBSERVATION"})
				}
				status.SetText(alertTerminalStatus("KERNEL", alertSourceStatus{TerminalError: "synthetic failure"}))
			})
		}
	}
	stopped := make(chan struct{})
	waf := func(ctx context.Context, _ *alertUIQueue, _ *alertReview, _ *tview.TextView) {
		<-ctx.Done()
		close(stopped)
	}
	done := make(chan error, 1)
	go func() { done <- runAlertsTUIWithSources(ctx, app, kernel, waf) }()
	waitForFrame := func(want string) string {
		t.Helper()
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		var frame string
		for {
			select {
			case frame = <-screen.frames:
				if strings.Contains(frame, want) {
					return frame
				}
			case <-timer.C:
				t.Fatalf("no frame with %q, last frame\n%s", want, frame)
			}
		}
	}
	waitForFrame("Rows 1")
	app.QueueEvent(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
	waitForFrame("Session row 1")
	app.QueueEvent(tcell.NewEventKey(tcell.KeyRune, 'h', tcell.ModNone))
	waitForFrame("Health | Drawn")
	close(more)
	frame := waitForFrame("KERNEL SOURCE: ERROR")
	for _, want := range []string{"h/Esc Back", "PAUSED", "Pending 128/128", "Missed 2", "No retained changes", "WAF SOURCE: LIVE CONNECTING"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("health page missing %q\n%s", want, frame)
		}
	}
	app.QueueEvent(tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone))
	frame = waitForFrame("Session row 1")
	for _, want := range []string{"Session row 1", "PAUSED", "Missed 2", "Pending 128/128", "WAF SOURCE: LIVE CONNECTING", "f Source i IP c All", "Ctrl+C Exit", "s Context", "Enforcement unverified."} {
		if !strings.Contains(frame, want) {
			t.Fatalf("paused frame missing %q\n%s", want, frame)
		}
	}
	if width == 60 {
		app.QueueEvent(tcell.NewEventKey(tcell.KeyRune, 'p', tcell.ModNone))
		frame = waitForFrame("Rows 128")
		for _, want := range []string{"FOLLOWING", "Missed 2", "Pending 0/128", "Evicted 1"} {
			if !strings.Contains(frame, want) {
				t.Fatalf("resumed frame missing %q\n%s", want, frame)
			}
		}
	} else {
		app.QueueEvent(tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone))
		app.QueueEvent(tcell.NewEventKey(tcell.KeyRune, '?', tcell.ModNone))
		help := waitForFrame("Filter feed")
		for _, label := range []string{"Clear filters", "Same IP and context", "( ) Same service", "Ctrl+C Exit"} {
			if !strings.Contains(help, label) {
				t.Fatalf("keyboard help missing %q", label)
			}
		}
		app.QueueEvent(tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone))
		app.QueueEvent(tcell.NewEventKey(tcell.KeyRune, 'f', tcell.ModNone))
		app.QueueEvent(tcell.NewEventKey(tcell.KeyRune, 'f', tcell.ModNone))
		frame = waitForFrame("No matching rows")
		for _, want := range []string{"Filter WAF", "Rows 0/1", "PAUSED", "Pending 128/128", "Missed 2",
			"Evicted 0", "KERNEL SOURCE: ERROR", "WAF SOURCE: LIVE CONNECTING", "NFT STRUCTURE:", "Press c"} {
			if !strings.Contains(frame, want) {
				t.Fatalf("no-match frame missing %q\n%s", want, frame)
			}
		}
		app.QueueEvent(tcell.NewEventKey(tcell.KeyRune, 'c', tcell.ModNone))
		app.QueueEvent(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone))
		waitForFrame("Session row 1")
	}
	app.QueueEvent(tcell.NewEventKey(tcell.KeyCtrlC, 0, tcell.ModNone))
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Ctrl+C did not exit the paused terminal")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("Ctrl+C returned before the other follower stopped")
	}
}

func TestAlertSelectionUsesOneStyleAndTextMarker(t *testing.T) {
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	v := newAlertReview()
	now := time.Unix(1, 0)
	v.receive(terminalAlert{received: now, source: "KERNEL", code: "OBSERVATION", color: tcell.ColorAqua})
	v.receive(terminalAlert{received: now, source: "WAF", code: "DETECTED", color: tcell.ColorYellow})
	for i, width := range []int{120, 80} {
		if i == 1 {
			reviewKey(v, tcell.KeyUp, 0)
		}
		screen.SetSize(width, 24)
		screen.Clear()
		v.table.SetRect(0, 0, width, 15)
		v.table.Draw(screen)
		row, _ := v.table.GetSelection()
		mark, _, _ := screen.Get(0, row)
		if row != 2-i || mark != ">" {
			t.Fatal("monochrome focus missing")
		}
		for _, x := range []int{0, 2, 20} {
			_, style, _ := screen.Get(x, row)
			fg, bg, attrs := style.Decompose()
			if fg != tcell.ColorWhite || bg != tcell.ColorMidnightBlue || attrs&tcell.AttrBold == 0 {
				t.Fatal("inconsistent focused row", row, x, fg, bg, attrs)
			}
		}
	}
}

func TestAlertDetailWalkKeepsFilteredWindow(t *testing.T) {
	v := newAlertReview()
	for _, src := range []string{"KERNEL", "WAF", "KERNEL", "WAF", "KERNEL"} {
		v.receive(terminalAlert{source: src, code: "DETECTED", ip: "192.0.2.1"})
	}
	v.receive(terminalAlert{source: "KERNEL", code: "OTHER", ip: "192.0.2.2"})
	v.setFilter("KERNEL", "192.0.2.1", "")
	reviewKey(v, tcell.KeyEnter, 0)
	check := func(row int, session uint64, keys string) {
		t.Helper()
		for _, key := range keys {
			reviewKey(v, tcell.KeyRune, key)
		}
		page, _ := v.pages.GetFrontPage()
		selected, _ := v.table.GetSelection()
		text := v.detail.GetText(false)
		if page != "detail" || selected != row || !v.paused || v.selected != session ||
			!strings.Contains(text, fmt.Sprintf("Filtered row %d of 3", row)) ||
			!strings.Contains(text, fmt.Sprintf("Session row %d | KERNEL", session)) {
			t.Fatal("selection", row, text)
		}
	}
	check(3, 5, "n")
	check(2, 3, "b")
	for range alertReviewLimit + 3 {
		v.receive(terminalAlert{source: "KERNEL", code: "NEW", ip: "192.0.2.1"})
	}
	check(1, 1, "bb")
	check(1, 1, "?n?")
	check(1, 1, "hnh")
	check(2, 3, "n")
	if v.count != alertReviewLimit || v.missed != 3 || strings.Contains(v.detail.GetText(false), "NEW") {
		t.Fatal("pending arrival disclosed")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	if page, _ := v.pages.GetFrontPage(); page != "feed" || v.selected != 3 || !v.paused {
		t.Fatal("back lost focus")
	}
	reviewKey(v, tcell.KeyRune, 'p')
	if v.paused || v.count != 0 || v.filter != "KERNEL" || v.address != "192.0.2.1" || v.selected != v.seen {
		t.Fatal("follow did not resume")
	}
}
