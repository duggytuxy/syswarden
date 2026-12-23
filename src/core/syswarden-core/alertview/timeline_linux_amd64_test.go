//go:build linux && amd64

package alertview

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestTriageTimelineSharedFixture(t *testing.T) {
	c, g := coverageFixture(t)
	_, page := c.readCoverage(t, g)
	data, err := os.ReadFile("testdata/triage-timeline.json")
	var golden bytes.Buffer
	if err != nil || json.Compact(&golden, data) != nil {
		t.Fatal("invalid cross-reader fixture", err)
	}
	// Input delivery order and an identical retry cannot change the
	// authorized order, even when three receipt times coincide.
	slices.Reverse(c.inputs)
	for _, q := range []SummaryQuery{
		{}, {Layer: "L4/L7"}, {Window: time.Minute}, {Severity: "uncertain"},
		{Layer: "L4", Severity: "high", StaleOnly: true, Window: 5 * time.Minute},
		{Layer: "L7", Severity: "critical"},
	} {
		grant := TimelineGrant{g, true, q}
		current := func() (TimelineGrant, error) { return grant, nil }
		got, err := ReadReceiptTimeline(c.reader, c.rows, current, c.fleet, c.inputs, q)
		if err != nil || got.Query != q || got.Rows == nil || got.Group != page.Group ||
			got.Peers != page.Peers || got.Gaps != page.Gaps || got.Coverage != page.Coverage ||
			got.At != page.At || got.Until != page.Until {
			t.Fatal("wrong timeline population or deadlines", q, err)
		}
		var want []ReceiptRow
		if err := json.Unmarshal(data, &want); err != nil {
			t.Fatal(err)
		}
		switch {
		case q.StaleOnly:
			want = want[3:]
			want[0].Event = 1
		case q.Layer == "L4/L7":
			want = slices.Delete(want, 1, 2)
			want[1].Group = 2
		case q.Window == time.Minute:
			want = want[:3]
		case q.Severity == "uncertain":
			want = want[1:3]
			want[0].Group, want[1].Group = 1, 2
		case q.Severity == "critical":
			want = want[:0]
		default:
			raw, err := json.Marshal(got.Rows)
			if err != nil || !bytes.Equal(raw, golden.Bytes()) {
				t.Fatal("timeline and terminal fixture differ", err)
			}
		}
		if !slices.Equal(got.Rows, want) {
			t.Fatal("wrong filtered timeline", q, got.Rows)
		}
		if raw, err := json.Marshal(grant); err != nil || string(raw) != "{}" {
			t.Fatal("serialized private grant")
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Events {
			for _, secret := range []string{e.EventRef, e.Bucket, node.NodeID, page.Scope, page.Selection, c.inputs[0].Event.Provenance.SourceID.Value} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Fatal("timeline disclosed a private identifier")
				}
			}
		}
	}
}

func TestTriageTimelineInterleavedGroups(t *testing.T) {
	c, g := coverageFixture(t)
	c.inputs[1].Event.ReceivedAt = "2026-01-01T00:00:01.000000001Z"
	c.inputs[2].Event.Layer = v5.Field{State: v5.Partial, Value: "L7"}
	c.inputs[3].Event.ReceivedAt = c.inputs[0].Event.ReceivedAt
	g.Page, c.fleet = selection(t, fleetFixture(t, node, g.Reports[0].Identity), "all", c.inputs...)
	var q SummaryQuery
	current := func() (TimelineGrant, error) { return TimelineGrant{g, true, q}, nil }
	got, err := ReadReceiptTimeline(c.reader, c.rows, current, c.fleet, c.inputs, q)
	if err != nil || len(got.Rows) != 4 || got.Rows[0].Group != 2 || got.Rows[1].Group != 1 ||
		got.Rows[2].Layer != "partial/L7" || got.Rows[3].Group != 1 || got.Rows[3].Event != 2 {
		t.Fatal("lost fractional ordering or nonadjacent tie", err, got.Rows)
	}
	q.Layer = "uncertain"
	got, err = ReadReceiptTimeline(c.reader, c.rows, current, c.fleet, c.inputs, q)
	if err != nil || len(got.Rows) != 1 || got.Rows[0].Group != 1 || got.Rows[0].Layer != "partial/L7" {
		t.Fatal("qualified layer or compact position lost")
	}
	// Exclude only the first authorized event. Group one must still
	// precede group two in the group list, even if its survivor came last.
	c.inputs[0].Event.ReceivedAt = "2025-12-31T23:59:02.999999999Z"
	c.inputs[4] = c.inputs[0]
	g.Page, c.fleet = selection(t, fleetFixture(t, node, g.Reports[0].Identity), "all", c.inputs...)
	q = SummaryQuery{Window: time.Minute}
	// The excluded receipt's lifetime ends inside the current second.
	// Its deadline still applies until the receipt becomes stale.
	if out, err := ReadReceiptTimeline(c.reader, c.rows, current, c.fleet, c.inputs, q); err != ErrUnavailable || out.Rows != nil {
		t.Fatal("filter widened a hidden receipt deadline")
	}
	c.now = instant.Add(time.Second - time.Nanosecond)
	got, err = ReadReceiptTimeline(c.reader, c.rows, current, c.fleet, c.inputs, q)
	if err != nil || len(got.Rows) != 3 || got.Rows[0].Group != 2 || got.Rows[1].Group != 3 ||
		got.Rows[2].Group != 1 || got.Rows[2].Event != 1 {
		t.Fatal("filtered group order changed", err, got.Rows)
	}
}

func TestTriageTimelineRefusal(t *testing.T) {
	for _, reason := range []string{
		"missing", "unknown layer", "invalid window", "aggregate", "denied", "unfiltered",
		"revoked", "query", "coverage", "grouping", "peer", "changed hidden event",
		"assessment", "expiry", "error",
	} {
		t.Run(reason, func(t *testing.T) {
			c, g := coverageFixture(t)
			q := SummaryQuery{Layer: "L7", Severity: "uncertain"}
			calls, expected := 0, 2
			current := func() (TimelineGrant, error) {
				calls++
				grant := TimelineGrant{g, true, q}
				if reason == "denied" {
					grant.AllowTimeline = false
				}
				if reason == "unfiltered" {
					grant.Query = SummaryQuery{}
				}
				if calls == 2 {
					switch reason {
					case "revoked":
						grant.AllowTimeline = false
					case "query":
						grant.Query.StaleOnly = true
					case "coverage":
						grant.AllowCoverage = false
					case "grouping":
						grant.AllowGrouping = false
					case "peer":
						c.auth.Trust.Revision++
					case "changed hidden event":
						c.inputs[0].Event.Layer.Value = "L3"
					case "assessment":
						grant.Reports[0].ValidUntil = instant
					case "expiry":
						c.now = g.Page.ValidUntil
					case "error":
						return grant, ErrInvalidView
					}
				}
				return grant, nil
			}
			switch reason {
			case "missing":
				expected, current = 0, nil
			case "unknown layer":
				expected, q.Layer = 0, "L7\x1b[2J"
			case "invalid window":
				expected, q.Window = 0, time.Minute+time.Nanosecond
			case "aggregate":
				expected, q.SeverityGaps = 0, true
			case "denied", "unfiltered":
				expected = 1
			}
			got, err := ReadReceiptTimeline(c.reader, c.rows, current, c.fleet, c.inputs, q)
			if err != ErrUnavailable || calls != expected || !reflect.DeepEqual(got, ReceiptTimeline{}) {
				t.Fatal("unauthorized timeline disclosed data", err, calls)
			}
		})
	}
}

func TestReadReceiptContextBindsFilteredPage(t *testing.T) {
	c, g := coverageFixture(t)
	_, frame := c.readCoverage(t, g)
	for _, sample := range []struct {
		query  SummaryQuery
		counts []int
		ties   int
	}{
		{SummaryQuery{}, []int{2, 1, 1}, 2},
		{SummaryQuery{Window: time.Minute}, []int{1, 1, 1}, 2},
		{SummaryQuery{StaleOnly: true}, []int{1}, 0},
		{SummaryQuery{Layer: "L4"}, []int{2}, 0},
		{SummaryQuery{Layer: "L5"}, nil, 0},
	} {
		calls := 0
		read := func() (ContextGrant, error) {
			calls++
			return ContextGrant{TimelineGrant{g, true, sample.query}, true}, nil
		}
		got, groups, err := ReadReceiptContext(c.reader, c.rows, read, c.fleet, c.inputs, sample.query)
		if err != nil || calls != 2 || got.Query != sample.query || got.Coverage != frame.Coverage || got.Gaps != frame.Gaps || got.Until != frame.Until || len(groups) != len(sample.counts) {
			t.Fatal("wrong filtered context", sample.query, err, calls, groups)
		}
		for i, w := range groups {
			if w.Group != i+1 || w.Count != sample.counts[i] || w.Tied != sample.ties || w.Between != 0 {
				t.Fatal("hidden or mismatched context", sample.query, w)
			}
		}
		for _, row := range got.Rows {
			window := groups[row.Group-1]
			if row.ReceivedAt.Before(window.First) || row.ReceivedAt.After(window.Last) || row.Event > window.Count || row.Layer != window.Layer {
				t.Fatal("row does not belong to visible group")
			}
		}
	}
}

func TestReadReceiptContextRefusesPartialAccess(t *testing.T) {
	for _, step := range []int{1, 2} {
		for _, change := range []string{"context", "timeline", "scope", "assessment", "expiry", "error"} {
			c, g := coverageFixture(t)
			q := SummaryQuery{Layer: "L4"}
			calls := 0
			current := func() (ContextGrant, error) {
				calls++
				a := ContextGrant{TimelineGrant{g, true, q}, true}
				if calls == step {
					switch change {
					case "context":
						a.AllowContext = false
					case "timeline":
						a.AllowTimeline = false
					case "scope":
						a.Query.Layer = "L7"
					case "assessment":
						a.Reports[0].ValidUntil = instant
					case "expiry":
						c.now = g.Page.ValidUntil
					case "error":
						return a, ErrInvalidView
					}
				}
				return a, nil
			}
			view, groups, err := ReadReceiptContext(c.reader, c.rows, current, c.fleet, c.inputs, q)
			if err != ErrUnavailable || !reflect.DeepEqual(view, ReceiptTimeline{}) || groups != nil {
				t.Fatal("partial context", change, step, err)
			}
		}
	}
}
