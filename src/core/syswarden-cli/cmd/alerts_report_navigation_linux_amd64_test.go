package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestAlertReportsWalkFrozenKindWithinCurrentFilter(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	key := func(k rune) { reviewKey(v, tcell.KeyRune, k) }
	move := func(k tcell.Key) { reviewKey(v, k, 0) }
	add := func(action string) {
		item, ok := wafTerminalRow(`{"action":"`+action+`","payload":"hidden"}`, alertPhaseLive, now)
		if !ok {
			t.Fatal("invalid fixture")
		}
		v.receive(item)
	}
	for range alertReviewLimit {
		v.receive(terminalAlert{received: now, source: "KERNEL", code: "OBSERVATION"})
	}
	for _, event := range []string{"DETECTED", "ALLOWED", "DETECTED", "SIMULATED-BAN", "DETECTED"} {
		add(event)
	}
	key('f')
	key('f')
	key('x')
	v.renderHealth(p, now)
	key(']')
	move(tcell.KeyHome)
	move(tcell.KeyLeft)
	check := func(target string) {
		t.Helper()
		for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}, {150, 45}} {
			got := drawAlertGuide(t, v, p, now, size[0], size[1])
			if !strings.Contains(got, target) || strings.Contains(got, "hidden") {
				t.Fatal("unexpected report cursor", target)
			}
		}
	}
	check("Receipt 1/3 | Filtered row 1")
	move(tcell.KeyEnd)
	move(tcell.KeyRight)
	check("Receipt 3/3 | Filtered row 5")
	move(tcell.KeyLeft)
	for range alertReviewLimit + 1 {
		add("DETECTED")
	}
	check("Receipt 2/3 | Filtered row 3")
	key(']')
	check("Receipt 1/1 | Filtered row 4")
	key('[')
	move(tcell.KeyHome)
	move(tcell.KeyRight)
	move(tcell.KeyEnter)
	if v.selected != alertReviewLimit+3 || !v.paused || v.count != alertReviewLimit || v.missed != 1 ||
		!strings.Contains(v.detail.GetText(false), "Enforcement and current state: unverified") {
		t.Fatal("picked a pending receipt or changed enforcement semantics")
	}
	key('x')
	v.renderHealth(p, now)
	key(']')
	check("Receipt 3/3 | Filtered row 5")
	move(tcell.KeyEscape)
	if v.selected != alertReviewLimit+3 {
		t.Fatal("cancel moved the underlying receipt")
	}
	key('p')
	if v.paused || v.filter != "WAF" || v.count != 0 {
		t.Fatal("resume lost filter or pending receipts")
	}
}
