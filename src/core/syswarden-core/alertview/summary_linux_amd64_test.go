//go:build linux && amd64

package alertview

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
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
