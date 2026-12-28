package investigation

import (
	"strings"
	"testing"
	"time"
)

func TestTriageOverviewKeepsReceiptScopeAndFocus(t *testing.T) {
	f := coverageFixture(t)
	at := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, at)
	keys := func(keys ...string) {
		for _, k := range keys {
			v.Key(k, at)
		}
	}
	keys("v", "[")
	checkCoverageLayout(t, &v, at, "Alert overview", "> Other exact", "Gaps 1", "Deferred 1", "Unrated")
	keys("enter")
	if v.Selected(at) != f.Events[1].EventRef {
		t.Fatal("tied receipts changed order")
	}
	keys("v", "]", "esc")
	if v.Selected(at) != f.Events[1].EventRef {
		t.Fatal("cancel lost focus")
	}
	keys("v", "]", "t", "enter")
	checkCoverageLayout(t, &v, at, "Alert overview", "Events 3/4", "L4/L7 only")
	if v.page.summaryLayer != "" || v.Selected(at) != "" {
		t.Fatal("retained choice on changed filter")
	}
	keys("]", "]")
	checkCoverageLayout(t, &v, at, "> L7", "Latest receipt (UTC)")
	got := strings.Join(strings.Fields(strings.Join(v.Lines(80, 24, at), " ")), " ")
	for _, want := range []string{"L4 2 1 2 0", "L7 1 0 0 1", "Other exact 0 0 0 0"} {
		if !strings.Contains(got, want) {
			t.Fatal("wrong overview subtotal", want)
		}
	}
	keys("enter")
	if v.Selected(at) != f.Events[2].EventRef {
		t.Fatal("partial severity omitted or silently reclassified")
	}
	keys("v", "s")
	checkCoverageLayout(t, &v, at, "No matching receipts", "Gaps 1", "Deferred 1")
	keys("x", "]")
	f.Revision++
	loadCoverage(t, &v, f, at)
	keys("enter")
	checkCoverageLayout(t, &v, at, "Alert overview")
	if v.page.summaryLayer != "" || v.Selected(at) != f.Events[2].EventRef {
		t.Fatal("replacement preserved a pending jump or lost the selected event")
	}
	checkCoverageLayout(t, &v, time.Unix(f.Until, 0), "unavailable")
}
