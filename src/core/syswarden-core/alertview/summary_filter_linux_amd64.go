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

func (g FilteredSummaryGrant) allows(query SummaryQuery) bool {
	return g.AllowFilteredSummary && g.Query == query && (!query.SeverityGaps || g.AllowSeverityGaps)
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
		if err != nil || !g.allows(query) {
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

type filterExclusion uint8

const (
	included filterExclusion = iota
	byLayer
	bySeverity
	byStaleOnly
	byWindow
)

// Keep the order fixed for all queries, even when several filters exclude
// the same receipt. Both aggregate readers use this exact predicate.
func (q SummaryQuery) firstExclusion(e v5.TriageEvent, uncertainLayer bool, at int64) (filterExclusion, error) {
	switch q.Layer {
	case "uncertain":
		if !uncertainLayer {
			return byLayer, nil
		}
	case "L4/L7":
		if e.Layer != "L4" && e.Layer != "L7" {
			return byLayer, nil
		}
	default:
		if q.Layer != "" && q.Layer != e.Layer {
			return byLayer, nil
		}
	}
	if q.Severity == "uncertain" {
		if slices.Contains(summaryRatings[:], e.Severity) {
			return bySeverity, nil
		}
	} else if q.Severity != "" && q.Severity != e.Severity {
		return bySeverity, nil
	}
	if q.StaleOnly && e.Receipt != v5.Stale {
		return byStaleOnly, nil
	}
	if q.Window == 0 {
		return included, nil
	}
	// DecodeCoverageTriage checked the canonical receipt timestamp. Include
	// the entire assessment second and exclude the entire cutoff second.
	receipt, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
	if err != nil {
		return included, ErrUnavailable
	}
	if receipt.Unix() <= at-int64(q.Window/time.Second) {
		return byWindow, nil
	}
	return included, nil
}

// AgeSummaryGrant permits a breakdown by receipt age for one specific
// population. A summary grant alone does not permit time-based inferences.
// Filtered must agree with the presence of a nonempty, valid query.
type AgeSummaryGrant struct {
	SummaryGrant
	AllowAges, Filtered bool         `json:"-"`
	Query               SummaryQuery `json:"-"`
}

// AgeSummary combines two projections of the same authenticated selection.
// The original peer coverage and expiry apply to both.
type AgeSummary struct {
	CoverageSummary
	Query SummaryQuery
	Ages  v5.ReceiptAges
}

func validSummarySelection(filtered bool, q SummaryQuery) bool {
	return !q.SeverityGaps && ((filtered && q.valid()) || (!filtered && q == (SummaryQuery{})))
}

// ReadAgeSummary checks both disclosure permissions on each resolution.
// Bind the exact query to a current authorization independent of the client.
func ReadAgeSummary(reader *peerread.Reader, rows []peerread.Row, current func() (AgeSummaryGrant, error), fleet v5.FleetStateView, inputs []Input, query SummaryQuery) (AgeSummary, error) {
	if current == nil {
		return AgeSummary{}, ErrUnavailable
	}
	frame, err := readSummaryPage(reader, rows, func() (SummaryGrant, error) {
		g, err := current()
		if err != nil || !g.AllowAges || g.Query != query || !validSummarySelection(g.Filtered, query) {
			return SummaryGrant{}, ErrUnavailable
		}
		return g.SummaryGrant, nil
	}, fleet, inputs)
	if err != nil {
		return AgeSummary{}, ErrUnavailable
	}
	return projectAges(frame, query)
}

// ReadPinnedAgeSummary requires separate authorization for this page,
// summary, exact query and age bands. Enforce expiry again at delivery.
func ReadPinnedAgeSummary(data []byte, pin TimelinePin, now time.Time, filtered bool, query SummaryQuery) (AgeSummary, error) {
	if !validSummarySelection(filtered, query) {
		return AgeSummary{}, ErrUnavailable
	}
	frame, err := readPinnedCoverage(data, pin, now)
	if err != nil {
		return AgeSummary{}, ErrUnavailable
	}
	return projectAges(frame, query)
}

func projectAges(frame v5.CoverageTriage, query SummaryQuery) (AgeSummary, error) {
	mask := make([]bool, len(frame.Events))
	summary, err := countSummary(frame, query, nil, mask)
	if err != nil {
		return AgeSummary{}, ErrUnavailable
	}
	ages, err := frame.VisibleReceiptAges(mask)
	if err != nil {
		return AgeSummary{}, ErrUnavailable
	}
	return AgeSummary{CoverageSummary: summary, Query: query, Ages: ages}, nil
}
