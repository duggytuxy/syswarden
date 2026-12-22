package investigation

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

func TestTriageFilterExplanationParity(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	raw := triageBytes(t, f)
	for _, tc := range []struct {
		keys, flags string
		rows        []string
	}{
		{"", "", []string{"Events 4/4", "L4 2 2 0 0 0 0 0"}},
		{"tssrw", "--window=1m --severity=high --stale-only --l4-l7", []string{
			"Events 0/4", "L2 1 0 1 1 0 0 0", "L4 2 0 2 0 0 1 1", "L7 1 0 1 0 1 0 0",
		}},
		{"wwrss4", "--stale-only --layer=L4 --window=5m --severity=high", []string{
			"Events 1/4", "L4 2 1 1 0 0 1 0", "L7 1 0 1 1 0 0 0",
		}},
		{"ssssss", "--severity=uncertain", []string{"Events 2/4", "L4 2 0 2 0 2 0 0", "L7 1 1 0 0 0 0 0"}},
	} {
		var v TriageView
		loadCoverage(t, &v, f, now)
		checkCoverageLayout(t, &v, now, "f Explain filters")
		for _, k := range tc.keys + "f" {
			v.Key(string(k), now)
		}
		options, err := ParseTriageFilter(strings.Fields("--explain-filters " + tc.flags))
		if err != nil {
			t.Fatal(err)
		}
		text, err := options.CoverageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now)
		if err != nil {
			t.Fatal(err)
		}
		compact := strings.Join(strings.Fields(text), " ")
		for _, row := range tc.rows {
			if !strings.Contains(compact, row) {
				t.Fatal("wrong receipt partition", tc.flags, row)
			}
		}
		for _, e := range f.Events {
			if strings.Contains(text, e.EventRef) || strings.Contains(text, e.Bucket) ||
				strings.Contains(text, e.ReceivedAt) || strings.Contains(text, "partial/critical") {
				t.Fatal("explanation exposed event details")
			}
		}
		checkCoverageLayout(t, &v, now, "Filter explanation", "Reporting 1/2", "Gaps 1", "Missing 1", "Stale-only")
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}} {
			lines := v.Lines(size[0], size[1], now)
			if strings.Join(lines[:len(lines)-1], "\n")+"\n" != text {
				t.Fatal("standalone and keyboard explanations disagree")
			}
		}
	}
}

func TestTriageFilterExplanationFocus(t *testing.T) {
	f := keyboardTriage()
	// Both L4 receipts miss the window. Only one fails stale-only first.
	f.Events[0].ReceivedAt = "2024-12-31T23:59:00Z"
	f.Events[2].ReceivedAt = "2024-12-31T23:59:00.999999999Z"
	now := time.Unix(f.At, 0)
	var v TriageView
	loadKeyboardTriage(t, &v, f, now)
	for _, key := range []string{"enter", "down", "g", "f", "w", "r", "t", "up"} {
		v.Key(key, now)
	}
	screen := func() string {
		return strings.Join(strings.Fields(strings.Join(v.Lines(80, 24, now), "\n")), " ")
	}
	if v.Selected(now) != "" || !strings.Contains(screen(), "L4 2 0 2 0 0 1 1") ||
		!strings.Contains(screen(), "Uncertain 2 0 2 2 0 0 0") || strings.Contains(screen(), "Reporting") {
		t.Fatal("failed to distinguish first exclusion or isolate v1")
	}
	// The same event moves to the start of its group on the next page.
	f.Revision++
	f.Events[0], f.Events[2] = f.Events[2], f.Events[0]
	f.Events[0].ReceivedAt = "2024-12-31T23:59:01Z"
	loadKeyboardTriage(t, &v, f, now)
	if v.Selected(now) != f.Events[0].EventRef || !strings.Contains(screen(), "L4 2 1 1 0 0 1 0") {
		t.Fatal("stale explanation or focus after replacement")
	}
	v.Key("o", now)
	checkCoverageLayout(t, &v, now, "Critical")
	v.Key("f", now)
	v.Key("x", now)
	if !strings.Contains(screen(), "Uncertain 2 2 0 0 0 0 0") {
		t.Fatal("reset retained filter exclusions")
	}
	v.Key("esc", now)
	checkCoverageLayout(t, &v, now, "Received at", ">    1 2024-12-31T23:59:01Z")
	v.Key("f", now)
	f.Revision++
	f.Events = triageEvents{}
	loadKeyboardTriage(t, &v, f, now)
	if !strings.Contains(screen(), "Events 0/0") || !strings.Contains(screen(), "L4 0 0 0 0 0 0 0") {
		t.Fatal("empty page retained prior counts")
	}
	if len(v.Lines(80, 24, time.Unix(f.Until, 0))) != 1 || strings.Contains(screen(), "Filter explanation") {
		t.Fatal("explanation survived expiry or clock rollback")
	}
}
