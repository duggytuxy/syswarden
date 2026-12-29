package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func drawAlertGuide(t *testing.T, v *alertReview, p *topologyPanel, at time.Time, width, height int) string {
	t.Helper()
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(width, height)
	p.render(at)
	v.renderHealth(p, at)
	status := func(source string, last time.Time) *tview.TextView {
		return tview.NewTextView().SetText(alertTerminalStatus(source, alertSourceStatus{Following: true, LastLiveEvent: last}))
	}
	frame := alertFrame(v, p, status("KERNEL", v.lastKernel), status("WAF", v.lastWAF))
	frame.SetRect(0, 0, width, height)
	frame.Draw(screen)
	got := alertScreenText(screen)
	if width >= 80 && !strings.Contains(got, "x Reports v Firewall") {
		t.Fatal("missing summary shortcuts")
	}
	for _, line := range strings.Split(v.health.GetText(false), "\n") {
		if !strings.Contains(got, line) {
			t.Fatalf("clipped %q at %dx%d\n%s", line, width, height, got)
		}
	}
	return got
}

func TestAlertReportsInspectFilteredReceipt(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	add := func(line string) {
		item, _ := wafTerminalRow(line, alertPhaseLive, now)
		v.receive(item)
	}
	for range alertReviewLimit {
		v.receive(terminalAlert{received: now, source: "KERNEL", code: "OBSERVATION"})
	}
	for _, line := range []string{
		`{"action":"DETECTED"}`, `{"action":"SIMULATED-BAN"}`, `{"action":"SHADOW-ALERT"}`,
		`{"action":"BANNED","action":"DETECTED"}`, `{"action":"DETECTED","payload":"private"}`,
		`{"action":"BANNED","ip":"192.0.2.1"}`, `{"action":"broken"`,
	} {
		add(line)
	}
	key('f')
	key('f')
	key('x')
	for range alertReviewLimit + 1 {
		add(`{"action":"ALLOWED"}`)
	}
	v.renderHealth(p, now)
	key(']')
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}, {150, 45}} {
		screen := drawAlertGuide(t, v, p, now, size[0], size[1])
		flat := strings.Join(strings.Fields(screen), " ")
		for _, expected := range []string{"Kernel observation 0 0", "> WAF detection 2 0", "WAF ban report 1 0",
			"WAF simulation 1 0", "WAF shadow alert 1 0", "WAF allow report 0 128", "WAF JSON error 1 0",
			"Unknown report 1 0", "Missed 1"} {
			if !strings.Contains(flat, expected) {
				t.Fatalf("missing %q\n%s", expected, screen)
			}
		}
		if strings.Contains(screen, "private") || strings.Contains(screen, "192.0.2.1") {
			t.Fatal("summary disclosed row fields")
		}
	}
	reviewKey(v, tcell.KeyEnter, 0)
	if v.selected != alertReviewLimit+5 || v.count != alertReviewLimit || !v.paused ||
		!strings.Contains(v.detail.GetText(false), "Filtered row 5 of 7") {
		t.Fatal("wrong session receipt after wrap")
	}
	key('x')
	v.renderHealth(p, now)
	for range 5 {
		key(']')
	}
	reviewKey(v, tcell.KeyEnter, 0)
	if v.selected != alertReviewLimit+7 || !strings.Contains(v.detail.GetText(false), "JSON ERROR") {
		t.Fatal("pending or empty category became a target")
	}
	key('p')
	if v.paused || v.count != 0 || v.retained != alertReviewLimit || v.filter != "WAF" {
		t.Fatal("resume lost filter or pending rows")
	}
}

func TestAlertFirewallReviewRechecksEveryLayer(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	v.receive(terminalAlert{received: now, source: "WAF", code: "DETECTED"})
	reviewKey(v, tcell.KeyEnter, 0)
	reviewKey(v, tcell.KeyRune, 'v')
	p.showDeclared = true
	r := unknownTopology(now)
	r.Generation, r.Input, r.Ingress, r.forward, r.declared = 17, "matched", "matched", "missing", "mismatch"
	p.deliver(r, now, now)
	v.receive(terminalAlert{received: now, source: "WAF", code: "ALLOWED"})
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}, {150, 45}} {
		screen := drawAlertGuide(t, v, p, now.Add(29*time.Second), size[0], size[1])
		flat := strings.Join(strings.Fields(screen), " ")
		for _, expected := range []string{"Age 29s", "Generation 17", "Input matched", "Ingress matched",
			"Forwarding missing Check the forwarding chain", "Declared mismatch Compare with approved rules",
			"Preserve shared rules", "cannot verify a ban"} {
			if !strings.Contains(flat, expected) {
				t.Fatalf("missing %q\n%s", expected, screen)
			}
		}
	}
	now = now.Add(topologyAge)
	screen := drawAlertGuide(t, v, p, now, 80, 24)
	if strings.Count(screen, "stale") < 4 || strings.Contains(screen, "Generation 17") || strings.Contains(screen, "matched") {
		t.Fatal("expired structure still visible")
	}
	p.deliver(unknownTopology(now), now, now)
	screen = drawAlertGuide(t, v, p, now, 80, 24)
	if strings.Count(screen, "unknown") < 4 || strings.Contains(screen, "mismatch") {
		t.Fatal("failed refresh carried forward prior findings")
	}
	p.showDeclared = false
	deliverHealth(p, now, "matched", "matched", "matched")
	screen = drawAlertGuide(t, v, p, now, 80, 24)
	if strings.Contains(screen, "Declared") || !strings.Contains(screen, "Generation 1") {
		t.Fatal("unexpected optional check or missing new sample")
	}
	reviewKey(v, tcell.KeyEscape, 0)
	if page, _ := v.pages.GetFrontPage(); page != "detail" || !v.paused || v.selected != 1 || v.count != 1 {
		t.Fatal("structural review displaced the receipt")
	}
}
