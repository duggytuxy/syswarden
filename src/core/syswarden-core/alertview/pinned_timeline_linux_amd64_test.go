package alertview

import (
	"bytes"
	"crypto/sha256"
	"os"
	"reflect"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestPinnedTimelineRequiresCanonicalCoverage(t *testing.T) {
	c, g := coverageFixture(t)
	data, page := c.readCoverage(t, g)
	grant := TimelineGrant{g, true, SummaryQuery{}}
	live, err := ReadReceiptTimeline(c.reader, c.rows, func() (TimelineGrant, error) { return grant, nil }, c.fleet, c.inputs, grant.Query)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(page.At, 0)
	pin := TimelinePin{sha256.Sum256(data), page.Scope, page.Selection, page.Group, page.Revision}
	for _, at := range []time.Time{now, time.Unix(page.Until, -1)} {
		read, err := ReadPinnedTimeline(data, pin, at)
		if err != nil || !reflect.DeepEqual(read, live) {
			t.Fatal("private and live projection disagree", err)
		}
	}
	v1, err := os.ReadFile("testdata/triage.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, altered := range map[string][]byte{
		"v1":          bytes.TrimSpace(v1),
		"unknown":     bytes.Replace(data, []byte(v5.CoverageTriageSchema), []byte("syswarden.fleet-triage.v3"), 1),
		"duplicate":   bytes.Replace(data, []byte(`"At":`), []byte(`"At":1,"At":`), 1),
		"trailing":    append(bytes.Clone(data), '\n'),
		"coverage":    bytes.Replace(data, []byte(`"Missing":1`), []byte(`"Missing":0`), 1),
		"over budget": make([]byte, v5.MaxTriageBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			p := pin
			p.SHA256 = sha256.Sum256(altered)
			if r, err := ReadPinnedTimeline(altered, p, now); err != ErrUnavailable || !reflect.DeepEqual(r, ReceiptTimeline{}) {
				t.Fatal("malformed page produced receipts")
			}
		})
	}
}

func TestPinnedContextBindsBothViews(t *testing.T) {
	c, g := coverageFixture(t)
	data, page := c.readCoverage(t, g)
	now := time.Unix(page.At, 0)
	pin := TimelinePin{sha256.Sum256(data), page.Scope, page.Selection, page.Group, page.Revision}
	timeline, windows, err := ReadPinnedContext(data, pin, now)
	old, oldErr := ReadPinnedTimeline(data, pin, now)
	if err != nil || oldErr != nil || !reflect.DeepEqual(old, timeline) || len(windows) == 0 {
		t.Fatal("mismatched timeline or context", err)
	}
	for _, row := range timeline.Rows {
		group := windows[row.Group-1]
		if group.Layer != row.Layer || group.Severity != row.Severity || group.Group != row.Group ||
			row.ReceivedAt.Before(group.First) || row.ReceivedAt.After(group.Last) || row.Event > group.Count {
			t.Fatal("crossed a group or time boundary")
		}
	}
	reject := func(b []byte, p TimelinePin, at time.Time) {
		t.Helper()
		got, rows, err := ReadPinnedContext(b, p, at)
		if err != ErrUnavailable || !reflect.DeepEqual(got, ReceiptTimeline{}) || rows != nil {
			t.Fatal("partial disclosure")
		}
	}
	reject(data, pin, now.Add(-time.Nanosecond))
	reject(data, pin, time.Unix(page.Until, 0))
	reject(append(bytes.Clone(data), ' '), pin, now)
	for _, mutate := range []func(*TimelinePin){
		func(p *TimelinePin) { p.SHA256[0]++ },
		func(p *TimelinePin) { p.Selection += "x" },
		func(p *TimelinePin) { p.Group += "x" },
		func(p *TimelinePin) { p.Scope += "x" },
		func(p *TimelinePin) { p.Revision++ },
	} {
		other := pin
		mutate(&other)
		reject(data, other, now)
	}
}

func TestPinnedFilteredReceiptParity(t *testing.T) {
	c, g := coverageFixture(t)
	data, frame := c.readCoverage(t, g)
	now := time.Unix(frame.At, 0)
	pin := TimelinePin{sha256.Sum256(data), frame.Scope, frame.Selection, frame.Group, frame.Revision}
	for _, q := range []SummaryQuery{{Layer: "L4/L7"}, {Window: time.Minute}, {Severity: "uncertain"}, {Layer: "L3", StaleOnly: true}, {StaleOnly: true, Window: time.Hour}} {
		grant := ContextGrant{TimelineGrant{g, true, q}, true}
		live, expected, err := ReadReceiptContext(c.reader, c.rows, func() (ContextGrant, error) { return grant, nil }, c.fleet, c.inputs, q)
		if err != nil {
			t.Fatal(err)
		}
		view, windows, err := ReadPinnedFilteredContext(data, pin, now, q)
		if err != nil || !reflect.DeepEqual(view, live) || !reflect.DeepEqual(windows, expected) {
			t.Fatal("pinned context differs", q, err)
		}
		plain, err := ReadPinnedFilteredTimeline(data, pin, now, q)
		if err != nil || !reflect.DeepEqual(plain, view) {
			t.Fatal("pinned timeline differs", q, err)
		}
	}
	reject := func(raw []byte, p TimelinePin, when time.Time, q SummaryQuery) {
		t.Helper()
		plain, e := ReadPinnedFilteredTimeline(raw, p, when, q)
		got, windows, err := ReadPinnedFilteredContext(raw, p, when, q)
		if e != ErrUnavailable || err != ErrUnavailable || !reflect.DeepEqual(got, ReceiptTimeline{}) || !reflect.DeepEqual(plain, got) || windows != nil {
			t.Fatal("partial output on refusal")
		}
	}
	for _, q := range []SummaryQuery{{}, {Layer: "L8"}, {StaleOnly: true, SeverityGaps: true}, {Window: time.Second}} {
		reject(data, pin, now, q)
	}
	q := SummaryQuery{Layer: "L3"}
	reject(data, pin, time.Unix(frame.Until, 0), q)
	other := pin
	other.Revision++
	reject(data, other, now, q)
	bad := append(bytes.Clone(data), ' ')
	other = pin
	other.SHA256 = sha256.Sum256(bad)
	reject(bad, other, now, q)
}

func TestPinnedSummaryMatchesAuthorizedPages(t *testing.T) {
	c, g := coverageFixture(t)
	data, frame := c.readCoverage(t, g)
	now := time.Unix(frame.At, 0)
	pin := TimelinePin{sha256.Sum256(data), frame.Scope, frame.Selection, frame.Group, frame.Revision}
	live, err := ReadCoverageSummary(c.reader, c.rows, func() (SummaryGrant, error) { return SummaryGrant{g, true}, nil }, c.fleet, c.inputs)
	got, e := ReadPinnedSummary(data, pin, now)
	if err != nil || e != nil || got != live || got.Rows[2].Events != 2 || got.Rows[5].Critical != 0 || got.Rows[5].Uncertain != 1 {
		t.Fatal("wrong full page summary", err, e)
	}
	for _, q := range []SummaryQuery{{Layer: "L4/L7"}, {Window: time.Minute}, {Severity: "uncertain"}, {Layer: "L3", StaleOnly: true}, {StaleOnly: true, Window: time.Hour}} {
		expected, err := ReadFilteredSummary(c.reader, c.rows, func() (FilteredSummaryGrant, error) { return filteredGrant(g, q), nil }, c.fleet, c.inputs, q)
		got, e := ReadPinnedFilteredSummary(data, pin, now, q)
		if e != nil || err != nil || got != expected || got.SeverityGaps != nil || got.Query != q || got.Coverage != frame.Coverage || got.Until != frame.Until {
			t.Fatal("changed selection or coverage", q, e, err)
		}
	}
	for _, q := range []SummaryQuery{{}, {Layer: "L8"}, {StaleOnly: true, SeverityGaps: true}, {Window: time.Second}} {
		if got, e := ReadPinnedFilteredSummary(data, pin, now, q); e != ErrUnavailable || got != (FilteredSummary{}) {
			t.Fatal("invalid selection returned data")
		}
	}
	reject := func(raw []byte, p TimelinePin, at time.Time) {
		t.Helper()
		if got, e := ReadPinnedFilteredSummary(raw, p, at, SummaryQuery{Layer: "L3"}); e != ErrUnavailable || got != (FilteredSummary{}) {
			t.Fatal("invalid empty selection")
		}
		if got, e := ReadPinnedSummary(raw, p, at); e != ErrUnavailable || got != (CoverageSummary{}) {
			t.Fatal("invalid page")
		}
	}
	reject(data, pin, time.Unix(frame.Until, 0))
	reject(data, pin, now.Add(-time.Nanosecond))
	bad := append(bytes.Clone(data), ' ')
	reject(bad, pin, now)
	other := pin
	other.SHA256 = sha256.Sum256(bad)
	reject(bad, other, now)
	other = pin
	other.Revision++
	reject(data, other, now)
}

func TestAgeSummaryRequiresIndependentPermission(t *testing.T) {
	c, g := coverageFixture(t)
	data, page := c.readCoverage(t, g)
	now := time.Unix(page.At, 0)
	pin := TimelinePin{sha256.Sum256(data), page.Scope, page.Selection, page.Group, page.Revision}
	for _, tc := range []struct {
		q    SummaryQuery
		want v5.ReceiptAges
	}{
		{SummaryQuery{}, v5.ReceiptAges{{3, 0}, {1, 1}}},
		{SummaryQuery{Layer: "L4", Window: time.Minute}, v5.ReceiptAges{{1, 0}}},
		{SummaryQuery{Layer: "L4/L7", StaleOnly: true}, v5.ReceiptAges{{0, 0}, {1, 1}}},
		{SummaryQuery{Severity: "critical"}, v5.ReceiptAges{}},
	} {
		filtered := tc.q != (SummaryQuery{})
		valid := AgeSummaryGrant{SummaryGrant: SummaryGrant{g, true}, AllowAges: true, Filtered: filtered, Query: tc.q}
		pinned, err := ReadPinnedAgeSummary(data, pin, now, filtered, tc.q)
		if err != nil || pinned.Ages != tc.want || pinned.Query != tc.q || pinned.Until != page.Until || pinned.Coverage != page.Coverage {
			t.Fatal("pinned counts", pinned.Ages, err)
		}
		live, err := ReadAgeSummary(c.reader, c.rows, func() (AgeSummaryGrant, error) { return valid, nil }, c.fleet, c.inputs, tc.q)
		if err != nil || live != pinned {
			t.Fatal("live and pinned disagree", err)
		}
		for _, change := range []func(*AgeSummaryGrant){
			func(a *AgeSummaryGrant) { a.AllowAges = false },
			func(a *AgeSummaryGrant) { a.AllowSummary = false },
			func(a *AgeSummaryGrant) { a.AllowCoverage = false },
			func(a *AgeSummaryGrant) { a.Filtered = !filtered },
			func(a *AgeSummaryGrant) { a.Query.Layer = "L6" },
		} {
			calls := 0
			got, err := ReadAgeSummary(c.reader, c.rows, func() (AgeSummaryGrant, error) {
				calls++
				a := valid
				if calls > 1 {
					change(&a)
				}
				return a, nil
			}, c.fleet, c.inputs, tc.q)
			if calls < 2 || err != ErrUnavailable || got != (AgeSummary{}) {
				t.Fatal("final read widened access", err)
			}
		}
	}
	wrong := pin
	wrong.Revision++
	for _, bad := range []struct {
		p        TimelinePin
		at       time.Time
		filtered bool
		q        SummaryQuery
	}{
		{wrong, now, false, SummaryQuery{}},
		{pin, time.Unix(page.Until, 0), false, SummaryQuery{}},
		{pin, now, true, SummaryQuery{}},
		{pin, now, false, SummaryQuery{Layer: "L4"}},
		{pin, now, true, SummaryQuery{Window: time.Second}},
		{pin, now, true, SummaryQuery{Layer: "L4", SeverityGaps: true}},
	} {
		if got, err := ReadPinnedAgeSummary(data, bad.p, bad.at, bad.filtered, bad.q); err != ErrUnavailable || got != (AgeSummary{}) {
			t.Fatal("bad request accepted")
		}
	}
}
