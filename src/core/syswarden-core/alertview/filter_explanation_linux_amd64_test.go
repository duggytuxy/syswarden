//go:build linux && amd64

package alertview

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestTriageFilterExplanation(t *testing.T) {
	c, g := coverageFixture(t)
	_, page := c.readCoverage(t, g)
	q := SummaryQuery{Layer: "L4/L7", Severity: "high", StaleOnly: true, Window: time.Minute}
	grant := FilterExplanationGrant{FilteredSummaryGrant: filteredGrant(g, q), AllowFilterExplanation: true}
	current := func() (FilterExplanationGrant, error) { return grant, nil }
	got, err := ReadFilterExplanation(c.reader, c.rows, current, c.fleet, c.inputs, q)
	want := [7]FilterExplanationRow{
		{Layer: "L2", Page: 1, Hidden: 1, ByLayer: 1},
		{Layer: "L3"},
		{Layer: "L4", Page: 2, Hidden: 2, ByStaleOnly: 1, ByWindow: 1},
		{Layer: "L5"}, {Layer: "L6"},
		{Layer: "L7", Page: 1, Hidden: 1, BySeverity: 1},
		{Layer: "Uncertain"},
	}
	if err != nil || got.Rows != want || got.Query != q || got.Coverage != page.Coverage ||
		got.Peers != page.Peers || got.Gaps != page.Gaps || got.Group != page.Group ||
		got.At != page.At || got.Until != page.Until {
		t.Fatal("empty result lost its exclusions, coverage or lease", got, err)
	}
	if data, err := json.Marshal(grant); err != nil || string(data) != "{}" {
		t.Fatal("private explanation grant serialized")
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range page.Events {
		for _, private := range []string{e.EventRef, e.Bucket, e.ReceivedAt, "partial/critical", page.Selection, page.Scope, node.NodeID} {
			if bytes.Contains(data, []byte(private)) {
				t.Fatal("private receipt disclosed")
			}
		}
	}
	// A wider window admits just the older receipt from the two-event group.
	q.Window = 5 * time.Minute
	grant.Query = q
	got, err = ReadFilterExplanation(c.reader, c.rows, current, c.fleet, c.inputs, q)
	want[2] = FilterExplanationRow{Layer: "L4", Page: 2, Shown: 1, Hidden: 1, ByStaleOnly: 1}
	if err != nil || got.Rows != want {
		t.Fatal("window changed another exclusion", got.Rows, err)
	}
	base, err := ReadFilteredSummary(c.reader, c.rows, func() (FilteredSummaryGrant, error) {
		return grant.FilteredSummaryGrant, nil
	}, c.fleet, c.inputs, q)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range got.Rows {
		if r.Shown != base.Rows[i].Events || r.Layer != base.Rows[i].Layer {
			t.Fatal("filtered counts and explanation disagree")
		}
	}
	if data, err := json.Marshal(base); err != nil || bytes.Contains(data, []byte("Hidden")) {
		t.Fatal("ordinary filtered summary widened")
	}
}

func TestTriageFilterExplanationUncertain(t *testing.T) {
	c, g := coverageFixture(t)
	c.inputs[2].Event.Layer = v5.Field{State: v5.Partial, Value: "L7"}
	c.inputs[3].Event.Layer = v5.Field{State: v5.Stale, Value: "L4"}
	g.Page, c.fleet = selection(t, fleetFixture(t, node, g.Reports[0].Identity), "all", c.inputs...)
	q := SummaryQuery{Layer: "uncertain", Severity: "uncertain"}
	current := func() (FilterExplanationGrant, error) {
		return FilterExplanationGrant{filteredGrant(g, q), true}, nil
	}
	g.Reports[0].ValidUntil = c.now.Add(5 * time.Second)
	c.now = g.Reports[0].ValidUntil
	got, err := ReadFilterExplanation(c.reader, c.rows, current, c.fleet, c.inputs, q)
	if err != nil || got.Coverage != (v5.TriageCoverage{Missing: 2}) || got.Gaps != 1 ||
		got.Rows[6] != (FilterExplanationRow{Layer: "Uncertain", Page: 2, Shown: 1, Hidden: 1, BySeverity: 1}) ||
		got.Rows[0].ByLayer != 1 || got.Rows[2].ByLayer != 1 || got.Rows[5].Page != 0 {
		t.Fatal("qualified values or expired assessment promoted", got, err)
	}
}

func TestTriageFilterExplanationPermission(t *testing.T) {
	for _, reason := range []string{"missing", "no filter", "invalid", "severity gaps", "denied", "revoked",
		"query", "filtered summary", "summary", "coverage", "report", "peer", "changed hidden receipt", "expired", "error"} {
		t.Run(reason, func(t *testing.T) {
			c, g := coverageFixture(t)
			q := SummaryQuery{Layer: "L7"}
			calls := 0
			current := func() (FilterExplanationGrant, error) {
				calls++
				grant := FilterExplanationGrant{filteredGrant(g, q), reason != "denied"}
				if calls == 2 {
					switch reason {
					case "revoked":
						grant.AllowFilterExplanation = false
					case "query":
						grant.Query.StaleOnly = true
					case "filtered summary":
						grant.AllowFilteredSummary = false
					case "summary":
						grant.AllowSummary = false
					case "coverage":
						grant.AllowCoverage = false
					case "report":
						grant.Reports[0].Missing = true
					case "peer":
						c.auth.Trust.Revision++
					case "changed hidden receipt":
						c.inputs[3].Event.Severity.Value = "low"
					case "expired":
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
			case "no filter":
				want, q = 0, SummaryQuery{}
			case "invalid":
				want, q.Window = 0, time.Second
			case "severity gaps":
				want, q.SeverityGaps = 0, true
			case "denied":
				want = 1
			}
			got, err := ReadFilterExplanation(c.reader, c.rows, current, c.fleet, c.inputs, q)
			if calls != want || err != ErrUnavailable || got != (FilterExplanation{}) {
				t.Fatal("disclosed unauthorized explanation", calls, err)
			}
		})
	}
}
