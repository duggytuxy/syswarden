package investigation

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

func TestTriageLayerSummary(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	v.Key("enter", now)
	v.Key("down", now)
	focus := v.Selected(now)
	v.Key("o", now)
	v.Key("down", now)
	for _, tc := range []struct {
		key   string
		flags []string
		want  string
	}{
		{"", nil, "L4 2 1 0 2 0 0 0 0"},
		{"r", []string{"--stale-only"}, "L4 1 1 0 1 0 0 0 0"},
		{"s", []string{"--stale-only", "--severity=critical"}, "L4 0 0 0 0 0 0 0 0"},
		{"x", nil, "L7 1 0 0 0 0 0 0 1"},
	} {
		v.Key(tc.key, now)
		args := append([]string{"--summary"}, tc.flags...)
		options, err := ParseTriageFilter(args)
		if err != nil {
			t.Fatal(err)
		}
		raw := triageBytes(t, f)
		text, err := options.CoverageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now)
		if err != nil || !strings.Contains(strings.Join(strings.Fields(text), " "), tc.want) ||
			strings.Contains(text, f.Events[0].ReceivedAt) || !strings.Contains(text, "Reporting 1/2") || !strings.Contains(text, "Gaps 1") {
			t.Fatal("wrong summary or unfiltered disclosure", err)
		}
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}} {
			lines := v.Lines(size[0], size[1], now)
			if len(lines) > size[1] || strings.Join(lines[:len(lines)-1], "\n")+"\n" != text {
				t.Fatal("reader disagreement")
			}
			for _, line := range lines {
				if len(line) > size[0] {
					t.Fatal("wide row")
				}
			}
		}
	}
	v.Key("esc", now)
	if v.page.mode != showEvents || !v.page.expanded || focus == "" || v.Selected(now) != focus {
		t.Fatal("lost event focus")
	}
	v.Key("o", now)
	if len(v.Lines(80, 24, time.Unix(f.Until, 0))) != 1 {
		t.Fatal("expired page remained visible")
	}
}

func TestTriageSummaryUncertainLayer(t *testing.T) {
	f := coverageFixture(t)
	for i := range f.Events {
		f.Events[i].Layer = "partial/L4"
		f.Events[i].Severity = "stale/high"
	}
	raw := triageBytes(t, f)
	opts, err := ParseTriageFilter([]string{"--summary", "--severity=uncertain"})
	if err != nil {
		t.Fatal(err)
	}
	text, err := opts.CoverageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, time.Unix(f.At, 0))
	if err != nil || !strings.Contains(strings.Join(strings.Fields(text), " "), "Uncertain 4 1 0 0 0 0 0 4") {
		t.Fatal("uncertainty discarded", err)
	}
}

func TestTriageSeverityGapParity(t *testing.T) {
	f := keyboardTriage()
	setFullCoverage(&f)
	f.Events[0].Severity, f.Events[2].Severity = "stale/high", "stale/high"
	other := f.Events[0]
	other.EventRef, other.Bucket, other.Severity = strings.Repeat("b", 64), strings.Repeat("c", 64), "not_applicable"
	f.Events = append(f.Events, other)
	raw := triageBytes(t, f)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	v.Key("g", now)
	for _, tc := range []struct {
		keys, flags string
		rows        []string
	}{
		{"", "", []string{"L2 1 0 0 1 0 0 0", "L4 3 0 2 0 0 0 1", "L7 1 1 0 0 0 0 0", "Uncertain 2 0 0 0 1 1 0"}},
		{"r", "--stale-only", []string{"L4 1 0 1 0 0 0 0", "L7 1 1 0 0 0 0 0", "Uncertain 0 0 0 0 0 0 0"}},
		{"twssssss", "--stale-only --l4-l7 --window=1m --severity=uncertain", []string{"Events 2/7", "L2 0 0 0 0 0 0 0", "L4 1 0 1 0 0 0 0"}},
		{"xs", "--severity=critical", []string{"Events 0/7", "L7 0 0 0 0 0 0 0"}},
	} {
		for _, k := range tc.keys {
			v.Key(string(k), now)
		}
		options, err := ParseTriageFilter(strings.Fields("--severity-gaps " + tc.flags))
		if err != nil {
			t.Fatal(err)
		}
		text, err := options.CoverageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now)
		if err != nil || strings.Contains(text, "stale/high") || strings.Contains(text, "partial/critical") ||
			strings.Contains(text, f.Events[0].ReceivedAt) || strings.Contains(text, f.Events[0].Bucket) {
			t.Fatal("gap report disclosed private details", err)
		}
		compact := strings.Join(strings.Fields(text), " ")
		for _, row := range tc.rows {
			if !strings.Contains(compact, row) {
				t.Fatal("wrong severity gaps", tc.flags, row)
			}
		}
		checkCoverageLayout(t, &v, now, "Severity gaps by layer", "Reporting 512/512", "Not applicable")
		lines := v.Lines(80, 24, now)
		if strings.Join(lines[:len(lines)-1], "\n")+"\n" != text {
			t.Fatal("standalone and keyboard reports disagree")
		}
	}
}

func TestTriageSeverityGapTransitions(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	for _, key := range []string{"enter", "down", "o", "g", "up", "w"} {
		v.Key(key, now)
	}
	if v.Selected(now) != "" {
		t.Fatal("movement behind the gap view replaced the hidden event")
	}
	f.Revision++
	f.Events[2].Severity = "rejected"
	loadCoverage(t, &v, f, now)
	v.Key("x", now)
	screen := strings.Join(strings.Fields(strings.Join(v.Lines(80, 24, now), "\n")), " ")
	if !strings.Contains(screen, "L7 1 0 0 0 0 1 0") || v.Selected(now) != f.Events[3].EventRef {
		t.Fatal("refresh lost focus or retained old classification")
	}
	v.Key("o", now)
	checkCoverageLayout(t, &v, now, "Critical")
	v.Key("g", now)
	v.Key("esc", now)
	checkCoverageLayout(t, &v, now, "Received at", ">    2")
	v.Key("g", now)
	v.Key("g", now)
	checkCoverageLayout(t, &v, now, "Received at", ">    2")
	v.Key("g", now)
	expired := time.Unix(f.Until, 0)
	v.Key("x", expired)
	if len(v.Lines(80, 24, expired)) != 1 || v.Selected(expired) != "" {
		t.Fatal("recovered an expired page")
	}
}

func TestTriageSummaryReceiptJump(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	keys := func(ks ...string) {
		for _, key := range ks {
			v.Key(key, now)
		}
	}
	original := v.Selected(now)
	keys("o", "]", "]")
	checkCoverageLayout(t, &v, now, ">L4", "[ ] L4", "Enter Latest receipt")
	if original == "" || v.Selected(now) != original {
		t.Fatal("cursor changed focus")
	}
	keys("]", "]", "enter")
	checkCoverageLayout(t, &v, now, "Group 3", "Timeline receipt 3 of 4")
	if v.Selected(now) != f.Events[2].EventRef {
		t.Fatal("wrong layer")
	}
	keys("o", "[", "[", "r", "enter")
	if v.Selected(now) != "" || v.page.mode != showLayerSummary {
		t.Fatal("filter revived stale choice")
	}
	keys("[", "enter")
	if v.Selected(now) != f.Events[3].EventRef {
		t.Fatal("jump did not use filtered selection")
	}
	keys("o", "x", "2", "4", "s", "]", "enter")
	if v.page.mode != showLayerSummary || v.page.summaryLayer != "" {
		t.Fatal("picked from empty result")
	}
	keys("x", "[")
	f.Events[1].Layer = "partial/L4"
	f.Events[3].ReceivedAt = f.Events[0].ReceivedAt
	f.Revision++
	loadCoverage(t, &v, f, now)
	keys("enter")
	if v.page.mode != showLayerSummary || v.page.summaryLayer != "" {
		t.Fatal("replacement inherited cursor")
	}
	keys("[")
	checkCoverageLayout(t, &v, now, ">Uncertain", "[ ] Uncertain")
	keys("enter")
	if v.Selected(now) != f.Events[1].EventRef {
		t.Fatal("qualified layer counted as exact")
	}
	keys("o", "]", "enter")
	if v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("lost order on tie")
	}
	keys("o", "]")
	if v.Selected(time.Unix(f.Until, 0)) != "" || v.page.summaryLayer != "" {
		t.Fatal("expired choice retained")
	}
}

func TestTriageReceiptAgesAtAssessment(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	v.Key("enter", now)
	focus := v.Selected(now)
	v.Key("m", now)
	read := func(want ...string) {
		t.Helper()
		for _, size := range [][2]int{{80, 24}, {120, 31}} {
			lines := v.Lines(size[0], size[1], now)
			if len(lines) > size[1] {
				t.Fatal("vertical overflow")
			}
			for _, l := range lines {
				if len(l) > size[0] {
					t.Fatal(l)
				}
			}
			text := strings.Join(strings.Fields(strings.Join(lines, " ")), " ")
			for _, s := range want {
				if !strings.Contains(text, s) {
					t.Fatal(s, text)
				}
			}
			if strings.Contains(text, f.Selection) || strings.Contains(text, f.Events[0].ReceivedAt) {
				t.Fatal("receipt details in ages")
			}
		}
	}
	read("Under 1m 3 0", "1m to <5m 1 1", "24h or more 0 0")
	now = time.Unix(f.Until, -1)
	read("Under 1m 3 0", "1m to <5m 1 1")
	v.Key("esc", now)
	if focus == "" || v.Selected(now) != focus {
		t.Fatal("focus lost")
	}
	v.Key("m", now)
	v.Key("w", now)
	read("Under 1m 3 0", "1m to <5m 0 0")
	v.Key("r", now)
	read("No matching receipts.")
	v.Key("w", now)
	read("Under 1m 0 0", "1m to <5m 1 1")
	now = time.Unix(f.Until, 0)
	read("unavailable")
}
