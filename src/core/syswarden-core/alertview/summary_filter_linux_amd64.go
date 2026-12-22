//go:build linux && amd64

package alertview

import (
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

// SummaryQuery narrows a verified page, with at least one active filter.
// Layer accepts L2 through L7, L4/L7 or uncertain. Severity accepts exact
// ratings or uncertain. Window accepts one or five minutes, one or 24 hours.
// A zero field leaves that dimension unrestricted.
type SummaryQuery struct {
	Layer, Severity string
	Window          time.Duration
	StaleOnly       bool
	SeverityGaps    bool
}

// FilteredSummaryGrant binds the precise combination and disclosure mode.
// A whole-page count alone cannot authorize smaller populations.
type FilteredSummaryGrant struct {
	SeverityGapGrant     `json:"-"`
	AllowFilteredSummary bool         `json:"-"`
	Query                SummaryQuery `json:"-"`
}

// FilteredSummary retains the applied query. Only Rows and SeverityGaps
// reflect it. Peer health, coverage and deadlines describe the full page.
type FilteredSummary struct {
	CoverageSummary
	Query        SummaryQuery
	SeverityGaps *[7]SeverityGapCounts `json:",omitempty"`
}

// ReadFilteredSummary rechecks the exact query and every underlying grant
// around the full projection. The resolver must establish the allowed query
// independently. Do not copy untrusted filters into a grant.
func ReadFilteredSummary(reader *peerread.Reader, rows []peerread.Row, current func() (FilteredSummaryGrant, error), fleet v5.FleetStateView, inputs []Input, query SummaryQuery) (FilteredSummary, error) {
	if current == nil || !query.valid() {
		return FilteredSummary{}, ErrUnavailable
	}
	out := FilteredSummary{Query: query}
	if query.SeverityGaps {
		out.SeverityGaps = new([7]SeverityGapCounts)
	}
	summary, err := readCoverageSummary(reader, rows, func() (SummaryGrant, error) {
		g, err := current()
		if err != nil || !g.AllowFilteredSummary || g.Query != query || query.SeverityGaps && !g.AllowSeverityGaps {
			return SummaryGrant{}, ErrUnavailable
		}
		return g.SummaryGrant, nil
	}, fleet, inputs, query, out.SeverityGaps)
	if err != nil {
		return FilteredSummary{}, ErrUnavailable
	}
	out.CoverageSummary = summary
	return out, nil
}

var summaryRatings = [...]string{"critical", "high", "medium", "low", "informational"}

func (q SummaryQuery) valid() bool {
	if q.Layer != "" && q.Layer != "uncertain" && q.Layer != "L4/L7" && !slices.Contains(summaryLayers[:6], q.Layer) {
		return false
	}
	if q.Severity != "" && q.Severity != "uncertain" && !slices.Contains(summaryRatings[:], q.Severity) {
		return false
	}
	switch q.Window {
	case 0:
		return q.Layer != "" || q.Severity != "" || q.StaleOnly
	case time.Minute, 5 * time.Minute, time.Hour, 24 * time.Hour:
		return true
	}
	return false
}

func (q SummaryQuery) matches(e v5.TriageEvent, uncertainLayer bool, at int64) bool {
	switch q.Layer {
	case "uncertain":
		if !uncertainLayer {
			return false
		}
	case "L4/L7":
		if e.Layer != "L4" && e.Layer != "L7" {
			return false
		}
	default:
		if q.Layer != "" && q.Layer != e.Layer {
			return false
		}
	}
	if q.Severity == "uncertain" {
		if slices.Contains(summaryRatings[:], e.Severity) {
			return false
		}
	} else if q.Severity != "" && q.Severity != e.Severity {
		return false
	}
	if q.StaleOnly && e.Receipt != v5.Stale {
		return false
	}
	if q.Window == 0 {
		return true
	}
	// DecodeCoverageTriage checked the canonical receipt timestamp. Include
	// the entire assessment second and exclude the entire cutoff second.
	receipt, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
	return err == nil && receipt.Unix() > at-int64(q.Window/time.Second)
}
