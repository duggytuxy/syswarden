package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

func TestPendingStepCommitsOnlyTheReviewedPrefix(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	enter := func() { reviewKey(v, tcell.KeyEnter, 0) }
	escape := func() { reviewKey(v, tcell.KeyEscape, 0) }
	page := func() string {
		name, _ := v.pages.GetFrontPage()
		return name
	}
	ban, ok := wafTerminalRow("{\"action\":\"BANNED\",\"jail\":\"WEB-SCAN\",\"ip\":\"192.0.2.7\"}", alertPhaseLive, now)
	if !ok || !v.startDashboardFeed("NEXT+WAF+BANNED") {
		t.Fatal("missing initial selection")
	}
	key('N')
	if page() != "feed" || !v.pauseNext {
		t.Fatal("preview interrupted following")
	}
	v.receive(ban)
	key('s')
	key('i')
	enter()
	key('N')
	if !strings.Contains(v.step.GetText(false), "No pending match") {
		t.Fatal("empty buffer offered a target")
	}
	for i := range 3 {
		other := ban
		switch i {
		case 0:
			other.code = "SIMULATED-BAN"
		case 1:
			other.ip = "192.0.2.8"
		case 2:
			other.contextKey = "WAF OTHER"
		}
		v.receive(other)
	}
	v.receive(ban)
	enter()
	if page() != "step" || v.selected != 1 || v.count != 4 || !strings.Contains(v.step.GetText(false), "Buffer changed") {
		t.Fatal("arrival changed an empty preview into a selection")
	}
	key('N')
	v.receive(ban)
	key('?')
	escape()
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}} {
		screen := drawAlertGuide(t, v, p, now, size[0], size[1])
		flat := strings.Join(strings.Fields(screen), " ")
		for _, label := range []string{"Next pending match", "Retained 1 1", "Pending 2 5", "Target session row 5",
			"Rows to move 4", "Retained rows to evict 0", "Still pending 1", "Matching 1", "Enter Advance"} {
			if !strings.Contains(flat, label) || strings.Contains(screen, "192.0.2.") || strings.Contains(screen, "WEB-SCAN") {
				t.Fatal("incomplete or overexposed preview", label, screen)
			}
		}
	}
	escape()
	if page() != "detail" || !v.paused || v.count != 5 || v.selected != 1 {
		t.Fatal("cancel lost original detail")
	}
	key('N')
	enter()
	if page() != "detail" || !v.paused || v.retained != 5 || v.count != 1 || v.selected != 5 ||
		v.pending[v.first].number != 6 || !strings.Contains(v.detail.GetText(false), "Filtered row 2 of 2") {
		t.Fatal("did not stop at the first matching receipt")
	}
	key('b')
	if v.selected != 1 {
		t.Fatal("lost the original retained match")
	}
	key('p')
	key('c')
	if v.count != 0 || v.paused || v.selected != 6 || v.table.GetRowCount() != 7 {
		t.Fatal("resume lost buffered or intermediate rows")
	}

	// Start at a full window. Overflow before the target changes the
	// prefix even if the original target itself remains in the buffer.
	v = newAlertReview()
	for range alertReviewLimit {
		v.receive(ban)
	}
	key('b')
	key('p')
	other := ban
	other.code = "DETECTED"
	v.receive(other)
	v.receive(other)
	for range alertReviewLimit - 2 {
		v.receive(ban)
	}
	key('N')
	v.receive(ban)
	enter()
	if page() != "step" || v.missed != 1 || v.evicted != 0 || v.count != alertReviewLimit {
		t.Fatal("overflow silently changed a reviewed prefix")
	}
	key('N')
	if !strings.Contains(v.step.GetText(false), "Retained rows to evict 2") {
		t.Fatal("missing eviction warning")
	}
	enter()
	if page() != "detail" || v.selected != alertReviewLimit+3 || v.count != alertReviewLimit-2 ||
		v.evictedBy.waf != 2 || v.missedBy.waf != 1 || v.evicted != 2 || !v.paused {
		t.Fatal("wrapped step changed losses or selection")
	}
	key('N')
	for range 3 {
		v.receive(ban)
	}
	enter()
	if page() != "step" || v.selected != alertReviewLimit+3 {
		t.Fatal("replaced a displaced target")
	}
	key('N')
	enter()
	if v.selected != alertReviewLimit+5 || v.count != alertReviewLimit-1 || v.evicted != 3 || v.missed != 2 {
		t.Fatal("wrong session after wrap")
	}
}
