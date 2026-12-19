//go:build linux && amd64

package alertview

import (
	"slices"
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

// ReadCoverageSummary keeps the source documents, identifiers and individual
// receipt times inside the authorized read boundary. Count individual events,
// not correlation buckets. Staleness and classification are independent.
func ReadCoverageSummary(reader *peerread.Reader, rows []peerread.Row, current func() (SummaryGrant, error), fleet v5.FleetStateView, inputs []Input) (CoverageSummary, error) {
	if current == nil {
		return CoverageSummary{}, ErrUnavailable
	}
	data, err := ReadCoverageTriage(reader, rows, func() (CoverageGrant, error) {
		g, err := current()
		if err != nil || !g.AllowSummary {
			return CoverageGrant{}, ErrUnavailable
		}
		return g.CoverageGrant, nil
	}, fleet, inputs)
	if err != nil {
		return CoverageSummary{}, ErrUnavailable
	}
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		return CoverageSummary{}, ErrUnavailable
	}
	out := CoverageSummary{At: frame.At, Until: frame.Until, Group: frame.Group, Peers: frame.Peers, Gaps: frame.Gaps, Coverage: frame.Coverage}
	layers := [...]string{"L2", "L3", "L4", "L5", "L6", "L7", "Uncertain"}
	for i, name := range layers {
		out.Rows[i].Layer = name
	}
	for _, event := range frame.Events {
		i := slices.Index(layers[:6], event.Layer)
		if i < 0 {
			i = 6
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
		}
	}
	return out, nil
}
