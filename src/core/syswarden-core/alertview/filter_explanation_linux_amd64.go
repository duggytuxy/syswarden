//go:build linux && amd64

package alertview

import (
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

// FilterExplanationGrant explicitly permits counts outside the filter
// for this exact query, viewer and authorized page. No export is implied.
type FilterExplanationGrant struct {
	FilteredSummaryGrant   `json:"-"`
	AllowFilterExplanation bool `json:"-"`
}

// FilterExplanation retains page-wide coverage, including when Shown is
// zero everywhere. Discard the result at Until or on earlier revocation.
type FilterExplanation struct {
	At, Until   int64
	Group       string
	Peers, Gaps int
	Coverage    v5.TriageCoverage
	Query       SummaryQuery
	Rows        [7]FilterExplanationRow
}

// FilterExplanationRow counts receipts in a single layer. Page equals
// Shown plus Hidden. The four first exclusions partition Hidden in order.
type FilterExplanationRow struct {
	Layer                                      string
	Page, Shown, Hidden                        int
	ByLayer, BySeverity, ByStaleOnly, ByWindow int
}

// ReadFilterExplanation requires an independently approved filter and
// rechecks the full grant before disclosing any counts. Severity gap
// breakdowns are a separate operation. No individual receipt is returned.
func ReadFilterExplanation(reader *peerread.Reader, rows []peerread.Row, current func() (FilterExplanationGrant, error), fleet v5.FleetStateView, inputs []Input, query SummaryQuery) (FilterExplanation, error) {
	if current == nil || !query.valid() || query.SeverityGaps {
		return FilterExplanation{}, ErrUnavailable
	}
	frame, err := readSummaryPage(reader, rows, func() (SummaryGrant, error) {
		g, err := current()
		if err != nil || !g.AllowFilterExplanation || !g.allows(query) {
			return SummaryGrant{}, ErrUnavailable
		}
		return g.SummaryGrant, nil
	}, fleet, inputs)
	if err != nil {
		return FilterExplanation{}, ErrUnavailable
	}
	out := FilterExplanation{At: frame.At, Until: frame.Until, Group: frame.Group, Peers: frame.Peers,
		Gaps: frame.Gaps, Coverage: frame.Coverage, Query: query}
	for i, name := range summaryLayers {
		out.Rows[i].Layer = name
	}
	for _, event := range frame.Events {
		i := summaryLayerIndex(event.Layer)
		reason, err := query.firstExclusion(event, i == 6, frame.At)
		if err != nil {
			return FilterExplanation{}, ErrUnavailable
		}
		row := &out.Rows[i]
		row.Page++
		switch reason {
		case included:
			row.Shown++
			continue
		case byLayer:
			row.ByLayer++
		case bySeverity:
			row.BySeverity++
		case byStaleOnly:
			row.ByStaleOnly++
		case byWindow:
			row.ByWindow++
		default:
			return FilterExplanation{}, ErrUnavailable
		}
		row.Hidden++
	}
	return out, nil
}
