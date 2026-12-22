package investigation

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTriageFilterParity(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	for _, tc := range []struct {
		flags, keys, counts string
		shown               []int
	}{
		{"--severity=critical", "s", "0/4 | Groups 0/3", nil},
		{"--severity=high", "ss", "2/4 | Groups 1/3", []int{0, 3}},
		{"--severity=uncertain", "ssssss", "2/4 | Groups 2/3", []int{1, 2}},
		{"--severity=uncertain --l4-l7", "tssssss", "1/4 | Groups 1/3", []int{2}},
		{"--layer=L2", "2", "1/4 | Groups 1/3", []int{1}},
		{"--layer=L3", "3", "0/4 | Groups 0/3", nil},
		{"--layer=L4 --window=1m", "4w", "1/4 | Groups 1/3", []int{0}},
		{"--layer=L5", "5", "0/4 | Groups 0/3", nil},
		{"--layer=L6", "6", "0/4 | Groups 0/3", nil},
		{"--layer=L7 --severity=critical", "7s", "0/4 | Groups 0/3", nil},
		{"--layer=uncertain", "u", "0/4 | Groups 0/3", nil},
		{"--layer=L4 --stale-only --window=5m --severity=high", "4rwwss", "1/4 | Groups 1/3", []int{3}},
		{"--window=1m --severity=high", "ssw", "1/4 | Groups 1/3", []int{0}},
		{"--stale-only --l4-l7 --window=5m --severity=high", "rtwwss", "1/4 | Groups 1/3", []int{3}},
		{"--window=1m --stale-only", "wr", "0/4 | Groups 0/3", nil},
		{"--window=1h", "www", "4/4 | Groups 3/3", []int{0, 3, 1, 2}},
		{"--window=24h", "wwww", "4/4 | Groups 3/3", []int{0, 3, 1, 2}},
	} {
		t.Run(tc.flags, func(t *testing.T) {
			filter, err := ParseTriageFilter(strings.Fields(tc.flags))
			if err != nil {
				t.Fatal(err)
			}
			raw := triageBytes(t, f)
			text, err := filter.CoverageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now)
			if err != nil || !strings.Contains(text, "Events "+tc.counts) || !strings.Contains(text, triageCoverageTable) || !strings.Contains(text, "Page stale 1") || strings.Contains(text, f.Selection) {
				t.Fatal("unexpected historical page", err)
			}
			if (len(tc.shown) == 0) != strings.Contains(text, "No matching events") {
				t.Fatal("empty state")
			}
			if strings.Count(text, "  Event ") != len(tc.shown) {
				t.Fatal("event count")
			}
			var v TriageView
			loadCoverage(t, &v, f, now)
			for _, k := range tc.keys {
				v.Key(string(k), now)
			}
			checkCoverageLayout(t, &v, now, "Events "+tc.counts, filter.summary(), triageCoverageTable, "Gaps 1")
			if !strings.HasPrefix(text, strings.Join(v.page.header(), "\n")+"\n") {
				t.Fatal("viewer headers disagree")
			}
			var got []string
			for _, g := range v.page.visible {
				for _, e := range g.events {
					got = append(got, e.EventRef)
				}
			}
			if len(got) != len(tc.shown) {
				t.Fatal("selection size")
			}
			for i, n := range tc.shown {
				e := f.Events[n]
				if got[i] != e.EventRef || !strings.Contains(text, e.ReceivedAt+" | "+e.Receipt) || strings.Contains(text, e.EventRef) {
					t.Fatal("wrong event")
				}
			}
			if len(tc.shown) == 1 {
				e := f.Events[tc.shown[0]]
				if !strings.Contains(text, "First "+e.ReceivedAt+"  Last "+e.ReceivedAt) {
					t.Fatal("range includes hidden event")
				}
			}
			old := f
			old.Coverage = nil
			old.Schema = triageSchemaV1
			v1 := triageBytes(t, old)
			before, err := filter.Text(v1, sha256.Sum256(v1), old.Scope, old.Selection, old.Revision, now)
			if err != nil || strings.Replace(text, triageCoverageTable, "", 1) != before {
				t.Fatal("v1/v2 disagreement")
			}
		})
	}
}

func TestTriageLayerSelection(t *testing.T) {
	f := keyboardTriage()
	setFullCoverage(&f)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	for _, k := range []string{"enter", "down", "u"} {
		v.Key(k, now)
	}
	checkCoverageLayout(t, &v, now, "Uncertain layers only", "Events 2/6", "partial/L4", "stale/L7",
		"Selection hidden", "2-7 Layer", "u Uncertain", "Reporting 512/512")
	if v.Selected(now) != "" {
		t.Fatal("filter selected a different event")
	}
	v.Key("g", now)
	checkCoverageLayout(t, &v, now, "Severity gaps by layer", "Uncertain layers only", "2-7 Layer", "u Uncertain")
	v.Key("t", now)
	checkCoverageLayout(t, &v, now, "L4/L7 only", "Events 3/6")
	f.Revision++
	f.Events[0], f.Events[2] = f.Events[2], f.Events[0]
	loadCoverage(t, &v, f, now)
	v.Key("t", now)
	checkCoverageLayout(t, &v, now, "Uncertain layers only", "Events 2/6")
	v.Key("o", now)
	v.Key("4", now)
	checkCoverageLayout(t, &v, now, "L4 only", "Events 2/6", "Critical")
	v.Key("esc", now)
	checkCoverageLayout(t, &v, now, "Received at", ">    1 2025-01-01T00:00:00Z")
	if v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("lost event identity across filters and replacement")
	}
	v.Key("4", now)
	checkCoverageLayout(t, &v, now, "All layers", "Events 6/6")
	v.Key("t", now)
	v.Key("7", now)
	checkCoverageLayout(t, &v, now, "L7 only", "Events 1/6")
	v.Key("x", now)
	checkCoverageLayout(t, &v, now, "All layers", "Received at")
}

func TestTriageLayerFilterSummaryParity(t *testing.T) {
	f := keyboardTriage()
	setFullCoverage(&f)
	now := time.Unix(f.At, 0)
	raw := triageBytes(t, f)
	for _, tc := range []struct{ keys, args, row string }{
		{"uo", "--layer=uncertain --summary", "Uncertain 2 0 0 0 0 0 0 2"},
		{"ug", "--layer=uncertain --severity-gaps", "Uncertain 2 0 0 0 1 1 0"},
		{"4o", "--layer=L4 --summary", "L4 2 1 0 2 0 0 0 0"},
		{"7g", "--layer=L7 --severity-gaps", "L7 1 1 0 0 0 0 0"},
	} {
		var v TriageView
		loadCoverage(t, &v, f, now)
		for _, k := range tc.keys {
			v.Key(string(k), now)
		}
		options, err := ParseTriageFilter(strings.Fields(tc.args))
		if err != nil {
			t.Fatal(err)
		}
		text, err := options.CoverageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now)
		lines := v.Lines(80, 24, now)
		if err != nil || strings.Join(lines[:len(lines)-1], "\n")+"\n" != text ||
			!strings.Contains(strings.Join(strings.Fields(text), " "), tc.row) ||
			strings.Contains(text, "partial/L4") || strings.Contains(text, "stale/L7") {
			t.Fatal("layer filter disagrees with visible summary", tc.args, err)
		}
	}
}

func TestTriageReceiptWindowPreservesFocus(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	v.Key("enter", now)
	v.Key("down", now)
	selected := f.Events[3].EventRef
	if v.Selected(now) != selected {
		t.Fatal("selection")
	}
	v.Key("w", now)
	checkCoverageLayout(t, &v, now, "Selection hidden", "Events 3/4", "Page stale 1", "Stale receipts 0")
	if v.Selected(now) != "" {
		t.Fatal("silently replaced by another receipt")
	}
	f.Revision++
	f.Events[3], f.Events[0] = f.Events[0], f.Events[3]
	loadCoverage(t, &v, f, now)
	v.Key("x", now)
	if v.Selected(now) != selected {
		t.Fatal("lost focus during refresh")
	}
	checkCoverageLayout(t, &v, now, "Received at", ">    1 2025-12-31T23:59:02Z")
	v.Key("r", now)
	v.Key("w", now)
	f.Revision++
	f.Events = f.Events[1:]
	loadCoverage(t, &v, f, now)
	v.Key("x", now)
	if v.Selected(now) == selected || v.page.expanded {
		t.Fatal("removed receipt retained")
	}
	expiry := time.Unix(f.Until, 0)
	v.Key("s", expiry)
	if v.Selected(expiry) != "" || strings.Contains(strings.Join(v.Lines(80, 24, expiry), "\n"), "Reporting") {
		t.Fatal("expired coverage visible")
	}
}

func TestTriageWindowUsesAssessmentSeconds(t *testing.T) {
	f := keyboardTriage()
	f.Events[2].ReceivedAt = "2024-12-31T23:59:00.999999999Z"
	f.Events[1].ReceivedAt = "2024-12-31T23:59:01Z"
	now := time.Unix(f.At+59, 0)
	var v TriageView
	loadKeyboardTriage(t, &v, f, now)
	v.Key("w", now)
	if v.page.matches != 5 || len(v.page.visible[0].events) != 1 || v.Selected(now) != f.Events[0].EventRef || v.page.visible[1].events[0] != f.Events[1] {
		t.Fatal("wrong seconds at the window boundary")
	}
	f.Revision++
	f.At++
	loadKeyboardTriage(t, &v, f, now)
	if v.page.matches != 4 || v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("window failed to advance with snapshot")
	}
	f.Events[1].Receipt = "invalid"
	raw := triageBytes(t, f)
	query, err := ParseTriageFilter([]string{"--window=1m", "--severity=high"})
	if err != nil {
		t.Fatal(err)
	}
	if text, err := query.Text(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now); err != ErrTriage || text != "" {
		t.Fatal("invalid excluded record accepted")
	}
}

func TestTriageFilterWorstCase(t *testing.T) {
	f := keyboardTriage()
	setFullCoverage(&f)
	e := f.Events[0]
	f.Events = nil
	for i := 1; i <= triageMaxEvents; i++ {
		e.EventRef = fmt.Sprintf("%064x", i)
		e.Bucket = e.EventRef
		e.Severity = "informational"
		e.Receipt = "stale"
		f.Events = append(f.Events, e)
	}
	now := time.Unix(f.At, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	for _, k := range "sssssrwwwwt" {
		v.Key(string(k), now)
	}
	for range triageMaxEvents {
		v.Key("j", now)
	}
	checkCoverageLayout(t, &v, now, "> 1024", "Events 1024/1024", "Stale receipts 1024", "Severity informational", "Page stale 1024")
	v.Key("enter", now)
	checkCoverageLayout(t, &v, now, "Received at", "Group 1024", "Page stale 1024")
}

func TestTriageExactSeverity(t *testing.T) {
	f := keyboardTriage()
	now := time.Unix(f.At, 0)
	for _, value := range []string{"critical", "high", "medium", "low", "informational"} {
		for _, prefix := range []string{"", "partial/", "stale/"} {
			f.Events[0].Severity = prefix + value
			f.Events[2].Severity = prefix + value
			raw := triageBytes(t, f)
			opt, err := ParseTriageFilter([]string{"--severity=" + value})
			if err != nil {
				t.Fatal(err)
			}
			text, err := opt.Text(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now)
			if err != nil || strings.Contains(text, "Events 2/6") != (prefix == "") || strings.Contains(text, "No matching events") != (prefix != "") {
				t.Fatal("incorrect severity match", prefix, value)
			}
		}
	}
}
