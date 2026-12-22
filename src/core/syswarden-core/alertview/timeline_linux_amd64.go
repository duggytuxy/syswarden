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
	if current == nil || query.SeverityGaps || query != (SummaryQuery{}) && !query.valid() {
		return ReceiptTimeline{}, ErrUnavailable
	}
	data, err := ReadCoverageTriage(reader, rows, func() (CoverageGrant, error) {
		g, err := current()
		if err != nil || !g.AllowTimeline || g.Query != query {
			return CoverageGrant{}, ErrUnavailable
		}
		return g.CoverageGrant, nil
	}, fleet, inputs)
	if err != nil {
		return ReceiptTimeline{}, ErrUnavailable
	}
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		return ReceiptTimeline{}, ErrUnavailable
	}
	return receiptTimeline(frame, query)
}

func receiptTimeline(frame v5.CoverageTriage, query SummaryQuery) (ReceiptTimeline, error) {
	out := ReceiptTimeline{
		At: frame.At, Until: frame.Until, Group: frame.Group, Peers: frame.Peers, Gaps: frame.Gaps,
		Coverage: frame.Coverage, Query: query, Rows: make([]ReceiptRow, 0),
	}
	// Match the terminal's group order even when a group's first receipt
	// is excluded. Compact the positions only after finding every match.
	type group struct{ number, visible int }
	var groups []group
	indices := make(map[string]int)
	for _, e := range frame.Events {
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
