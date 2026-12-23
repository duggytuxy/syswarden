//go:build linux && amd64

package alertview

import (
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

// TimelineGrant authorizes individual receipt times, classifications and
// their grouping for one exact query. Resolve it independently on each read.
// An empty query requires permission to see every receipt on the page.
type TimelineGrant struct {
	CoverageGrant `json:"-"`
	AllowTimeline bool         `json:"-"`
	Query         SummaryQuery `json:"-"`
}

// ReceiptTimeline is a private historical projection. The caller must enforce
// Until and discard the result on revocation. Peer counts cover the full page.
type ReceiptTimeline struct {
	At, Until   int64
	Group       string
	Peers, Gaps int
	Coverage    v5.TriageCoverage
	Query       SummaryQuery
	Rows        []ReceiptRow
}

// ReceiptRow uses one-based positions in the filtered group view. Positions
// cannot identify a subject or authorize a lookup on another delivery.
type ReceiptRow struct {
	Group, Event             int
	ReceivedAt               time.Time
	Receipt, Layer, Severity string
}

// ReadReceiptTimeline checks the complete selection before filtering. Keep
// the viewer and the grant under one stable read lease. A summary permission
// cannot disclose individual receipts, even when the query matches.
func ReadReceiptTimeline(reader *peerread.Reader, rows []peerread.Row, current func() (TimelineGrant, error), fleet v5.FleetStateView, inputs []Input, query SummaryQuery) (ReceiptTimeline, error) {
	frame, err := readTimelinePage(reader, rows, current, fleet, inputs, query)
	if err != nil {
		return ReceiptTimeline{}, ErrUnavailable
	}
	return receiptTimeline(frame, query)
}

// ContextGrant permits comparison across the receipts in one exact timeline
// query. Permission to read a timeline alone does not grant this view.
type ContextGrant struct {
	TimelineGrant `json:"-"`
	AllowContext  bool `json:"-"`
}

// ReadReceiptContext returns one timeline and its matching windows from a
// single authorized coverage page. Resolve both permissions under the same
// viewer lease before and after the read. Keep expiry and disconnect checks
// in force at delivery, including for a query with no matching receipts.
func ReadReceiptContext(reader *peerread.Reader, rows []peerread.Row, current func() (ContextGrant, error), fleet v5.FleetStateView, inputs []Input, query SummaryQuery) (ReceiptTimeline, []v5.ReceiptWindow, error) {
	if current == nil {
		return ReceiptTimeline{}, nil, ErrUnavailable
	}
	frame, err := readTimelinePage(reader, rows, func() (TimelineGrant, error) {
		g, err := current()
		if err != nil || !g.AllowContext {
			return TimelineGrant{}, ErrUnavailable
		}
		return g.TimelineGrant, nil
	}, fleet, inputs, query)
	if err != nil {
		return ReceiptTimeline{}, nil, ErrUnavailable
	}
	return receiptContext(frame, query)
}

func readTimelinePage(reader *peerread.Reader, rows []peerread.Row, current func() (TimelineGrant, error), fleet v5.FleetStateView, inputs []Input, query SummaryQuery) (v5.CoverageTriage, error) {
	if current == nil || query.SeverityGaps || query != (SummaryQuery{}) && !query.valid() {
		return v5.CoverageTriage{}, ErrUnavailable
	}
	data, err := ReadCoverageTriage(reader, rows, func() (CoverageGrant, error) {
		g, err := current()
		if err != nil || !g.AllowTimeline || g.Query != query {
			return CoverageGrant{}, ErrUnavailable
		}
		return g.CoverageGrant, nil
	}, fleet, inputs)
	if err != nil {
		return v5.CoverageTriage{}, ErrUnavailable
	}
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		return v5.CoverageTriage{}, ErrUnavailable
	}
	return frame, nil
}

func receiptTimeline(frame v5.CoverageTriage, query SummaryQuery) (ReceiptTimeline, error) {
	return projectTimeline(frame, query, nil)
}

func receiptContext(frame v5.CoverageTriage, query SummaryQuery) (ReceiptTimeline, []v5.ReceiptWindow, error) {
	visible := make([]bool, len(frame.Events))
	timeline, err := projectTimeline(frame, query, visible)
	if err != nil {
		return ReceiptTimeline{}, nil, ErrUnavailable
	}
	windows, err := frame.VisibleReceiptWindows(visible)
	if err != nil {
		return ReceiptTimeline{}, nil, ErrUnavailable
	}
	return timeline, windows, nil
}

func projectTimeline(frame v5.CoverageTriage, query SummaryQuery, visible []bool) (ReceiptTimeline, error) {
	out := ReceiptTimeline{
		At: frame.At, Until: frame.Until, Group: frame.Group, Peers: frame.Peers, Gaps: frame.Gaps,
		Coverage: frame.Coverage, Query: query, Rows: make([]ReceiptRow, 0),
	}
	// Match the terminal's group order even when a group's first receipt
	// is excluded. Compact the positions only after finding every match.
	type group struct{ number, visible int }
	var groups []group
	indices := make(map[string]int)
	for n, e := range frame.Events {
		i, exists := indices[e.Bucket]
		if !exists {
			i = len(groups)
			indices[e.Bucket] = i
			groups = append(groups, group{})
		}
		reason, err := query.firstExclusion(e, summaryLayerIndex(e.Layer) == 6, frame.At)
		if err != nil {
			return ReceiptTimeline{}, ErrUnavailable
		}
		if reason != included {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
		if err != nil {
			return ReceiptTimeline{}, ErrUnavailable
		}
		if visible != nil {
			visible[n] = true
		}
		groups[i].visible++
		out.Rows = append(out.Rows, ReceiptRow{
			Group: i, Event: groups[i].visible, ReceivedAt: at,
			Receipt: e.Receipt, Layer: e.Layer, Severity: e.Severity,
		})
	}
	count := 0
	for i := range groups {
		if groups[i].visible > 0 {
			count++
			groups[i].number = count
		}
	}
	for i := range out.Rows {
		out.Rows[i].Group = groups[out.Rows[i].Group].number
	}
	// Equal instants keep the original authorized order across groups.
	slices.SortStableFunc(out.Rows, func(a, b ReceiptRow) int { return b.ReceivedAt.Compare(a.ReceivedAt) })
	return out, nil
}
