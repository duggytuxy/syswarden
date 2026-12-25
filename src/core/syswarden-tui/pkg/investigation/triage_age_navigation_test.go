package investigation

import (
	"strings"
	"testing"
	"time"
)

func TestTriageAgeJumpPreservesSelectionAndGrant(t *testing.T) {
	f := coverageFixture(t)
	at := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, at)
	keys := func(keys ...string) {
		for _, key := range keys {
			v.Key(key, at)
		}
	}
	keys("m", "]")
	checkCoverageLayout(t, &v, at, "> Under 1m", "Enter Latest receipt")
	keys("]", "]")
	checkCoverageLayout(t, &v, at, "> 1m to <5m")
	keys("enter")
	checkCoverageLayout(t, &v, at, "Timeline receipt 4 of 4")
	selected := v.Selected(at)
	if selected == "" {
		t.Fatal("no selection")
	}
	keys("m", "[", "[", "esc")
	if v.Selected(at) != selected {
		t.Fatal("cancel changed focus")
	}
	keys("m", "]", "r", "enter")
	if v.page.mode != showReceiptAges || v.page.summaryAge != 0 {
		t.Fatal("filter retained an age choice")
	}
	keys("]", "enter")
	checkCoverageLayout(t, &v, at, "Timeline receipt 1 of 1")
	keys("m", "[")
	f.Revision++
	loadCoverage(t, &v, f, at)
	if v.page.summaryAge != 0 {
		t.Fatal("replaced page retained a pick")
	}
	keys("m", "]")
	at = time.Unix(f.Until, 0)
	keys("enter")
	if v.Selected(at) != "" || !strings.Contains(strings.Join(v.Lines(80, 24, at), " "), "unavailable") {
		t.Fatal("expired disclosure")
	}
}
