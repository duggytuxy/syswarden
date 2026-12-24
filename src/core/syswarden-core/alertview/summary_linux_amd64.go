//go:build linux && amd64

package alertview

import (
	"slices"
	"strings"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

// SummaryGrant requires the complete coverage read and a separate decision
// to disclose its aggregate to this viewer. Neither grant permits export.
type SummaryGrant struct {
	CoverageGrant `json:"-"`
	AllowSummary  bool `json:"-"`
}

// CoverageSummary describes one private page, never a fleet-wide rate or
// evidence of enforcement. The final row contains every uncertain layer.
// The caller must enforce Until, discard on revocation and resolve each read.
type CoverageSummary struct {
	At, Until   int64
	Group       string
	Peers, Gaps int
	Coverage    v5.TriageCoverage
	Rows        [7]LayerSummary
}

type LayerSummary struct {
	Layer                                                                string
	Events, Stale, Critical, High, Medium, Low, Informational, Uncertain int
}

// SeverityGapGrant adds permission to break down uncertain ratings. The
// ordinary summary must keep those states combined.
type SeverityGapGrant struct {
	SummaryGrant      `json:"-"`
	AllowSeverityGaps bool `json:"-"`
}

// SeverityGapSummary partitions each Rows[i].Uncertain into the six
// non-present severity states at the same index. Stale here describes
// the rating, independent of the receipt age counted by LayerSummary.
type SeverityGapSummary struct {
	CoverageSummary
	SeverityGaps [7]SeverityGapCounts
}

type SeverityGapCounts struct {
	Partial, Stale, Missing, Unavailable, Rejected, NotApplicable int
}

// ReadSeverityGaps requires both disclosure decisions on each resolution.
// No qualified rating value or individual receipt leaves the read boundary.
func ReadSeverityGaps(reader *peerread.Reader, rows []peerread.Row, current func() (SeverityGapGrant, error), fleet v5.FleetStateView, inputs []Input) (SeverityGapSummary, error) {
	if current == nil {
		return SeverityGapSummary{}, ErrUnavailable
	}
	var result SeverityGapSummary
	summary, err := readCoverageSummary(reader, rows, func() (SummaryGrant, error) {
		g, err := current()
		if err != nil || !g.AllowSeverityGaps {
			return SummaryGrant{}, ErrUnavailable
		}
		return g.SummaryGrant, nil
	}, fleet, inputs, SummaryQuery{}, &result.SeverityGaps)
	if err != nil {
		return SeverityGapSummary{}, ErrUnavailable
	}
	result.CoverageSummary = summary
	return result, nil
}

// ReadCoverageSummary keeps the source documents, identifiers and individual
// receipt times inside the authorized read boundary. Count individual events,
// not correlation buckets. Staleness and classification are independent.
func ReadCoverageSummary(reader *peerread.Reader, rows []peerread.Row, current func() (SummaryGrant, error), fleet v5.FleetStateView, inputs []Input) (CoverageSummary, error) {
	return readCoverageSummary(reader, rows, current, fleet, inputs, SummaryQuery{}, nil)
}

var summaryLayers = [...]string{"L2", "L3", "L4", "L5", "L6", "L7", "Uncertain"}

func readSummaryPage(reader *peerread.Reader, rows []peerread.Row, current func() (SummaryGrant, error), fleet v5.FleetStateView, inputs []Input) (v5.CoverageTriage, error) {
	if current == nil {
		return v5.CoverageTriage{}, ErrUnavailable
	}
	data, err := ReadCoverageTriage(reader, rows, func() (CoverageGrant, error) {
		g, err := current()
		if err != nil || !g.AllowSummary {
			return CoverageGrant{}, ErrUnavailable
		}
		return g.CoverageGrant, nil
	}, fleet, inputs)
	if err != nil {
		return v5.CoverageTriage{}, ErrUnavailable
	}
	return v5.DecodeCoverageTriage(data)
}

func summaryLayerIndex(layer string) int {
	if i := slices.Index(summaryLayers[:6], layer); i >= 0 {
		return i
	}
	return 6
}

func readCoverageSummary(reader *peerread.Reader, rows []peerread.Row, current func() (SummaryGrant, error), fleet v5.FleetStateView, inputs []Input, query SummaryQuery, gaps *[7]SeverityGapCounts) (CoverageSummary, error) {
	frame, err := readSummaryPage(reader, rows, current, fleet, inputs)
	if err != nil {
		return CoverageSummary{}, ErrUnavailable
	}
	return projectCoverageSummary(frame, query, gaps)
}

// Both reader paths must classify exactly the same validated events. Keep
// uncertain layers and qualified ratings out of their exact counterparts.
func projectCoverageSummary(frame v5.CoverageTriage, query SummaryQuery, gaps *[7]SeverityGapCounts) (CoverageSummary, error) {
	return countSummary(frame, query, gaps, nil)
}

// If requested, retain the exact selection for the age breakdown. Apply
// filters once so a hidden receipt cannot affect either set of counts.
func countSummary(frame v5.CoverageTriage, query SummaryQuery, gaps *[7]SeverityGapCounts, visible []bool) (CoverageSummary, error) {
	out := CoverageSummary{At: frame.At, Until: frame.Until, Group: frame.Group, Peers: frame.Peers, Gaps: frame.Gaps, Coverage: frame.Coverage}
	for i, name := range summaryLayers {
		out.Rows[i].Layer = name
	}
	for n, event := range frame.Events {
		i := summaryLayerIndex(event.Layer)
		reason, err := query.firstExclusion(event, i == 6, frame.At)
		if err != nil {
			return CoverageSummary{}, ErrUnavailable
		}
		if reason != included {
			continue
		}
		if visible != nil {
			visible[n] = true
		}
		row := &out.Rows[i]
		row.Events++
		if event.Receipt == v5.Stale {
			row.Stale++
		}
		switch event.Severity {
		case "critical":
			row.Critical++
		case "high":
			row.High++
		case "medium":
			row.Medium++
		case "low":
			row.Low++
		case "informational":
			row.Informational++
		default:
			row.Uncertain++
			if gaps != nil && !gaps[i].add(event.Severity) {
				return CoverageSummary{}, ErrUnavailable
			}
		}
	}
	return out, nil
}

// The canonical page decoder has already checked each qualified value.
func (c *SeverityGapCounts) add(severity string) bool {
	state, _, _ := strings.Cut(severity, "/")
	switch state {
	case v5.Partial:
		c.Partial++
	case v5.Stale:
		c.Stale++
	case v5.Missing:
		c.Missing++
	case v5.Unavailable:
		c.Unavailable++
	case v5.Rejected:
		c.Rejected++
	case v5.NotApplicable:
		c.NotApplicable++
	default:
		return false
	}
	return true
}
