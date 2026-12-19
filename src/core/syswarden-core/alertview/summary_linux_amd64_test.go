//go:build linux && amd64

package alertview

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestFleetCoverageSummary(t *testing.T) {
	c, g := coverageFixture(t)
	_, page := c.readCoverage(t, g)
	current := func() (SummaryGrant, error) { return SummaryGrant{g, true}, nil }
	got, err := ReadCoverageSummary(c.reader, c.rows, current, c.fleet, c.inputs)
	if err != nil || got.Peers != 2 || got.Gaps != 1 || got.Until != page.Until || got.At != page.At ||
		got.Coverage != page.Coverage || got.Coverage.Deferred != 1 || got.Coverage.Filtering.Unknown != 1 ||
		got.Rows[0] != (LayerSummary{Layer: "L2", Events: 1, Uncertain: 1}) ||
		got.Rows[2] != (LayerSummary{Layer: "L4", Events: 2, Stale: 1, High: 2}) ||
		got.Rows[5] != (LayerSummary{Layer: "L7", Events: 1, Uncertain: 1}) {
		t.Fatal("aggregate disagrees with authorized source page", err)
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{page.Scope, page.Selection, page.Events[0].EventRef, page.Events[0].ReceivedAt, page.Events[0].Bucket, g.Reports[0].Identity.NodeID} {
		if bytes.Contains(data, []byte(private)) {
			t.Fatal("individual receipt disclosed")
		}
	}
}

func TestFleetCoverageSummaryRevalidation(t *testing.T) {
	for _, why := range []string{"summary", "coverage", "peer", "report", "clock", "expired observation", "expired grant"} {
		t.Run(why, func(t *testing.T) {
			c, g := coverageFixture(t)
			g.Reports[0].ValidUntil = instant.Add(10 * time.Second)
			count := 0
			current := func() (SummaryGrant, error) {
				count++
				s := SummaryGrant{g, true}
				if count == 2 {
					switch why {
					case "summary":
						s.AllowSummary = false
					case "coverage":
						s.AllowCoverage = false
					case "peer":
						s.PeerRevision++
					case "report":
						s.Reports[0].Missing = true
					case "clock":
						c.now = c.now.Add(-time.Second)
					case "expired grant":
						c.now = s.Page.ValidUntil
					case "expired observation":
						c.now = s.Reports[0].ValidUntil
					}
				}
				return s, nil
			}
			got, err := ReadCoverageSummary(c.reader, c.rows, current, c.fleet, c.inputs)
			if count != 2 {
				t.Fatal("missing second review")
			}
			if why == "expired observation" {
				if err != nil || got.Coverage.Missing != 2 || got.Coverage.Deferred != 0 || got.Rows[2].Events != 2 {
					t.Fatal("expired assessment counted or historical counts lost", err)
				}
			} else if err != ErrUnavailable || got != (CoverageSummary{}) {
				t.Fatal("partial summary disclosed")
			}
		})
	}
}

func TestFleetSeverityGaps(t *testing.T) {
	c, g := coverageFixture(t)
	_, page := c.readCoverage(t, g)
	grant := SeverityGapGrant{SummaryGrant: SummaryGrant{g, true}, AllowSeverityGaps: true}
	got, err := ReadSeverityGaps(c.reader, c.rows, func() (SeverityGapGrant, error) { return grant, nil }, c.fleet, c.inputs)
	if err != nil || got.SeverityGaps != ([7]SeverityGapCounts{0: {Unavailable: 1}, 5: {Partial: 1}}) {
		t.Fatal("wrong severity gaps on the shared page", err)
	}
	base, err := ReadCoverageSummary(c.reader, c.rows, func() (SummaryGrant, error) { return grant.SummaryGrant, nil }, c.fleet, c.inputs)
	if err != nil || got.CoverageSummary != base {
		t.Fatal("gap review changed the ordinary summary", err)
	}
	if data, err := json.Marshal(grant); err != nil || string(data) != "{}" {
		t.Fatal("private grant serialized")
	}
	if data, err := json.Marshal(base); err != nil || bytes.Contains(data, []byte("SeverityGaps")) {
		t.Fatal("ordinary disclosure widened")
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range page.Events {
		for _, hidden := range []string{e.EventRef, e.Bucket, e.ReceivedAt, "partial/critical", page.Selection, page.Scope, node.NodeID} {
			if bytes.Contains(data, []byte(hidden)) {
				t.Fatal("gap summary disclosed private event details")
			}
		}
	}
}

func TestFleetSeverityGapStates(t *testing.T) {
	c, g := coverageFixture(t)
	template := c.inputs[0]
	c.inputs = nil
	for _, rating := range []v5.Field{
		{State: v5.Partial, Value: "critical"}, {State: v5.Stale, Value: "low"},
		{State: v5.Missing}, {State: v5.Unavailable}, {State: v5.Rejected}, {State: v5.NotApplicable},
	} {
		in := template
		in.Event.EventID.Value = rating.State
		in.Event.Severity = rating
		if rating.State == v5.Partial {
			in.Event.ReceivedAt = instant.Add(-time.Minute).Format(time.RFC3339Nano)
		}
		c.inputs = append(c.inputs, in)
	}
	unknown := c.inputs[1]
	unknown.Event.EventID.Value = "uncertain.layer"
	unknown.Event.Layer = v5.Field{State: v5.Partial, Value: "L4"}
	// Include an identical retry and a distinct event in the same bucket.
	another := c.inputs[0]
	another.Event.EventID.Value = "another"
	c.inputs = append(c.inputs, unknown, c.inputs[0], another)
	g.Page, c.fleet = selection(t, fleetFixture(t, node, g.Reports[0].Identity), "all", c.inputs...)
	current := func() (SeverityGapGrant, error) { return SeverityGapGrant{SummaryGrant{g, true}, true}, nil }
	got, err := ReadSeverityGaps(c.reader, c.rows, current, c.fleet, c.inputs)
	want := SeverityGapCounts{Partial: 2, Stale: 1, Missing: 1, Unavailable: 1, Rejected: 1, NotApplicable: 1}
	if err != nil || got.SeverityGaps != ([7]SeverityGapCounts{2: want, 6: {Stale: 1}}) ||
		got.Rows[2] != (LayerSummary{Layer: "L4", Events: 7, Stale: 2, Uncertain: 7}) ||
		got.Rows[6] != (LayerSummary{Layer: "Uncertain", Events: 1, Uncertain: 1}) {
		t.Fatal("lost a pending classification or mixed receipt age with rating state", err)
	}
}

func TestFleetSeverityGapAuthority(t *testing.T) {
	for _, reason := range []string{"initial denial", "revoked", "summary", "coverage", "peer", "changed inputs", "expired", "resolver error"} {
		t.Run(reason, func(t *testing.T) {
			c, g := coverageFixture(t)
			if got, err := ReadSeverityGaps(c.reader, c.rows, nil, c.fleet, c.inputs); err != ErrUnavailable || got != (SeverityGapSummary{}) {
				t.Fatal("accepted missing grant resolver")
			}
			lookups := 0
			c.beforePeerLookup = func() {
				lookups++
				if reason == "changed inputs" && lookups == 2 {
					c.inputs[2].Event.Severity.Value = "low"
				}
			}
			calls := 0
			current := func() (SeverityGapGrant, error) {
				calls++
				s := SeverityGapGrant{SummaryGrant{g, true}, reason != "initial denial"}
				if calls == 2 {
					switch reason {
					case "revoked":
						s.AllowSeverityGaps = false
					case "summary":
						s.AllowSummary = false
					case "coverage":
						s.AllowCoverage = false
					case "peer":
						c.auth.Trust.Revision++
					case "expired":
						c.now = g.Page.ValidUntil
					case "resolver error":
						return s, ErrInvalidView
					}
				}
				return s, nil
			}
			got, err := ReadSeverityGaps(c.reader, c.rows, current, c.fleet, c.inputs)
			wantCalls := 2
			if reason == "initial denial" {
				wantCalls = 1
			}
			if calls != wantCalls || err != ErrUnavailable || got != (SeverityGapSummary{}) {
				t.Fatal("disclosed unauthorized severity gaps")
			}
		})
	}
}
