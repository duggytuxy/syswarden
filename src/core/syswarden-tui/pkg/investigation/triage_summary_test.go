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
	if v.page.summary || !v.page.expanded || focus == "" || v.Selected(now) != focus {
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
