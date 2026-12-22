//go:build linux && amd64

package alertview

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func filteredGrant(g CoverageGrant, q SummaryQuery) FilteredSummaryGrant {
	return FilteredSummaryGrant{
		SeverityGapGrant:     SeverityGapGrant{SummaryGrant{g, true}, q.SeverityGaps},
		AllowFilteredSummary: true, Query: q,
	}
}

func TestTriageFilteredSummary(t *testing.T) {
	c, g := coverageFixture(t)
	_, page := c.readCoverage(t, g)
	for _, test := range []struct {
		query SummaryQuery
		row   LayerSummary
		gaps  SeverityGapCounts
	}{
		{SummaryQuery{Layer: "L4"}, LayerSummary{Layer: "L4", Events: 2, High: 2, Stale: 1}, SeverityGapCounts{}},
		{SummaryQuery{Layer: "L4", Window: time.Minute}, LayerSummary{Layer: "L4", Events: 1, High: 1}, SeverityGapCounts{}},
		{SummaryQuery{Layer: "L4", StaleOnly: true, Window: 5 * time.Minute, Severity: "high"},
			LayerSummary{Layer: "L4", Events: 1, High: 1, Stale: 1}, SeverityGapCounts{}},
		{SummaryQuery{Layer: "L4/L7", Severity: "uncertain", SeverityGaps: true},
			LayerSummary{Layer: "L7", Events: 1, Uncertain: 1}, SeverityGapCounts{Partial: 1}},
		{SummaryQuery{Layer: "L2", SeverityGaps: true}, LayerSummary{Layer: "L2", Events: 1, Uncertain: 1}, SeverityGapCounts{Unavailable: 1}},
		{SummaryQuery{Layer: "L7", Severity: "critical"}, LayerSummary{}, SeverityGapCounts{}},
		{SummaryQuery{Window: time.Minute, StaleOnly: true}, LayerSummary{}, SeverityGapCounts{}},
	} {
		q := test.query
		granted := filteredGrant(g, q)
		current := func() (FilteredSummaryGrant, error) { return granted, nil }
		got, err := ReadFilteredSummary(c.reader, c.rows, current, c.fleet, c.inputs, q)
		if err != nil || got.Query != q || got.Coverage != page.Coverage || got.Peers != page.Peers ||
			got.Gaps != page.Gaps || got.At != page.At || got.Until != page.Until || got.Group != page.Group {
			t.Fatal("filter changed scope, health or deadlines", q, err)
		}
		var gaps [7]SeverityGapCounts
		for i, layer := range []string{"L2", "L3", "L4", "L5", "L6", "L7", "Uncertain"} {
			want := LayerSummary{Layer: layer}
			if layer == test.row.Layer {
				want, gaps[i] = test.row, test.gaps
			}
			if got.Rows[i] != want {
				t.Fatal("wrong filtered row", q, got.Rows[i])
			}
		}
		if (got.SeverityGaps != nil) != q.SeverityGaps || got.SeverityGaps != nil && *got.SeverityGaps != gaps {
			t.Fatal("incorrect severity disclosure", q)
		}
		if data, err := json.Marshal(granted); err != nil || string(data) != "{}" {
			t.Fatal("private grant serialized")
		}
		data, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range page.Events {
			for _, hidden := range []string{event.EventRef, event.Bucket, event.ReceivedAt, "partial/critical", page.Selection, page.Scope, node.NodeID} {
				if bytes.Contains(data, []byte(hidden)) {
					t.Fatal("filtered counts disclosed private event details")
				}
			}
		}
	}
}

func TestTriageFilteredSummaryUncertainLayers(t *testing.T) {
	c, g := coverageFixture(t)
	c.inputs[2].Event.Layer = v5.Field{State: v5.Partial, Value: "L7"}
	c.inputs[3].Event.Layer = v5.Field{State: v5.Stale, Value: "L4"}
	g.Page, c.fleet = selection(t, fleetFixture(t, node, g.Reports[0].Identity), "all", c.inputs...)
	for _, layer := range []string{"L4/L7", "uncertain"} {
		q := SummaryQuery{Layer: layer, SeverityGaps: true}
		current := func() (FilteredSummaryGrant, error) { return filteredGrant(g, q), nil }
		got, err := ReadFilteredSummary(c.reader, c.rows, current, c.fleet, c.inputs, q)
		if err != nil || got.SeverityGaps == nil || got.Rows[5].Events != 0 {
			t.Fatal("partial layer counted as exact", err)
		}
		if layer == "uncertain" {
			if got.Rows[6] != (LayerSummary{Layer: "Uncertain", Events: 2, Stale: 1, High: 1, Uncertain: 1}) ||
				got.Rows[2].Events != 0 || got.SeverityGaps[6] != (SeverityGapCounts{Partial: 1}) {
				t.Fatal("layer and severity qualifiers confused")
			}
		} else if got.Rows[2].Events != 1 || got.Rows[6].Events != 0 || *got.SeverityGaps != ([7]SeverityGapCounts{}) {
			t.Fatal("L4/L7 included a qualified layer")
		}
	}
}

func TestTriageFilteredSummaryInvalidQueries(t *testing.T) {
	c, g := coverageFixture(t)
	for _, q := range []SummaryQuery{
		{}, {SeverityGaps: true}, {Layer: "l2"}, {Layer: "L8"}, {Layer: "L4\x1b[2J"},
		{Layer: "partial/L7"}, {Severity: "stale/high"}, {Severity: "HIGH"},
		{Window: -time.Second}, {Window: 2 * time.Minute}, {Window: time.Minute + 1},
	} {
		current := func() (FilteredSummaryGrant, error) { return filteredGrant(g, q), nil }
		if got, err := ReadFilteredSummary(c.reader, c.rows, current, c.fleet, c.inputs, q); err != ErrUnavailable || got != (FilteredSummary{}) {
			t.Fatal("unsupported query widened the review")
		}
	}
}

func TestTriageFilteredSummaryRevalidation(t *testing.T) {
	for _, reason := range []string{"missing", "denied", "different query", "revoked", "layer", "rating", "window", "receipt", "mode", "gap authority", "summary", "peer", "changed hidden event", "expiry", "error"} {
		t.Run(reason, func(t *testing.T) {
			c, g := coverageFixture(t)
			q := SummaryQuery{Layer: "L7", Severity: "uncertain", Window: time.Minute, SeverityGaps: true}
			calls := 0
			current := func() (FilteredSummaryGrant, error) {
				calls++
				grant := filteredGrant(g, q)
				if reason == "denied" {
					grant.AllowFilteredSummary = false
				}
				if reason == "different query" {
					grant.Query.Layer = "L2"
				}
				if calls == 2 {
					switch reason {
					case "revoked":
						grant.AllowFilteredSummary = false
					case "layer":
						grant.Query.Layer = "L4"
					case "rating":
						grant.Query.Severity = ""
					case "window":
						grant.Query.Window = time.Hour
					case "receipt":
						grant.Query.StaleOnly = true
					case "mode":
						grant.Query.SeverityGaps = false
					case "gap authority":
						grant.AllowSeverityGaps = false
					case "summary":
						grant.AllowSummary = false
					case "peer":
						c.auth.Trust.Revision++
					case "changed hidden event":
						c.inputs[0].Event.Severity.Value = "low"
					case "expiry":
						c.now = g.Page.ValidUntil
					case "error":
						return grant, ErrInvalidView
					}
				}
				return grant, nil
			}
			want := 2
			switch reason {
			case "missing":
				want, current = 0, nil
			case "denied", "different query":
				want = 1
			}
			got, err := ReadFilteredSummary(c.reader, c.rows, current, c.fleet, c.inputs, q)
			if calls != want || err != ErrUnavailable || got != (FilteredSummary{}) {
				t.Fatal("unauthorized filtered summary")
			}
		})
	}
}
