package alertview

import (
	"time"

	v5 "syswarden-core/contracts/v5"
)

// StructureCounts partitions one selection once for each layer and once
// for the overall finding. Unknown includes peers without a receipt.
type StructureCounts struct {
	Matched, Missing, Mismatch, Unknown, Stale int
}

func (c *StructureCounts) add(value string) {
	switch value {
	case "matched":
		c.Matched++
	case "missing":
		c.Missing++
	case "mismatch":
		c.Mismatch++
	case v5.Stale:
		c.Stale++
	default:
		c.Unknown++
	}
}

// StructureSummary contains no member identities, positions or generations.
// RecheckAt is exclusive and cannot extend the separate viewer grant.
type StructureSummary struct {
	Total                                    int
	Nodes, Input, Ingress, Forward, Declared StructureCounts
	RecheckAt                                time.Time
}

// SummarizeStructure validates the entire authorized population before
// counting. Call only under a separate grant for aggregate disclosure.
// Missing input can affect three checks but contributes only one node.
func SummarizeStructure(c TopologyRead, fleet v5.FleetStateView, inputs []TopologyInput) (StructureSummary, error) {
	review, err := inspectStructure(c, fleet, inputs, false)
	return review.StructureSummary, err
}

// StructureCheck keeps all four outcomes for one affected fleet position.
// A difference and a missing assessment can require both follow-ups.
type StructureCheck struct {
	Position                          int
	Input, Ingress, Forward, Declared string
	Difference, Refresh               bool
}

// LayerFinding is a reference into this inspection only. It never
// supplies the identity, generation or contents of an earlier receipt.
type LayerFinding struct {
	Position int    `json:"-"`
	Finding  string `json:"-"`
}

// LayerReview separates structural differences from incomplete evidence.
// A gap needs a new measurement before it can support a policy comparison.
type LayerReview struct {
	Label, Compare       string `json:"-"`
	Differences, Refresh int    `json:"-"`
	// A missing component is an assessed difference. An absent sample
	// supplies no evidence about the presence of that component.
	Assessed, Inconclusive, Expired, Absent int            `json:"-"`
	Positions                               []LayerFinding `json:"-"`
}

// LayerSteps preserves both kinds of work on a mixed observation.
// Labels come from the closed layer list, never the supplied report.
type LayerSteps struct {
	Compare, Refresh []string `json:"-"`
	// Partition the policy comparisons without losing their layer order.
	Missing, Mismatch []string `json:"-"`
	// One reason covers all refresh steps at this position. An expired
	// or absent receipt cannot supply even a partial set of findings.
	RefreshReason string `json:"-"`
}

// StructureWork partitions affected positions once across all layers.
// A matched node requires no structural work. This classification has
// no control or packet evidence and cannot authorize a change.
type StructureWork struct {
	CompareOnly, Both, RefreshOnly []int `json:"-"`
}

// StructureInspection is private. Positions start at one and refer only to
// this exact selection. Refresh counts nodes with any incomplete check.
type StructureInspection struct {
	StructureSummary
	Affected   []StructureCheck
	ByLayer    [4]LayerReview `json:"-"`
	Refresh    int
	ByPosition map[int]LayerSteps `json:"-"`
	Work       StructureWork      `json:"-"`
}

// InspectStructure requires independent permission for counts, positions
// and per-layer findings on every selected node. The counts-only reader
// never returns a position or a count of intersections between layers.
func InspectStructure(c TopologyRead, fleet v5.FleetStateView, inputs []TopologyInput, allowNodeChecks bool) (StructureInspection, error) {
	if !allowNodeChecks {
		return StructureInspection{}, ErrUnavailable
	}
	inspection, err := inspectStructure(c, fleet, inputs, true)
	if err != nil {
		return StructureInspection{}, err
	}
	inspection.ByLayer = [4]LayerReview{
		{Label: "Input", Compare: "Check the table and input hook against the approved policy."},
		{Label: "Ingress", Compare: "Compare device hooks and drop rules with the approved policy."},
		{Label: "Forwarding", Compare: "Check the forwarding chain and its shared dependencies."},
		{Label: "Declared rules", Compare: "Compare the approved declarations with the observed input rules."},
	}
	// Use only the same authorized, freshness-checked rows as the node
	// view. Keep fleet order and every affected layer of a mixed result.
	inspection.ByPosition = make(map[int]LayerSteps, len(inspection.Affected))
	for _, row := range inspection.Affected {
		var steps LayerSteps
		for i, finding := range [...]string{row.Input, row.Ingress, row.Forward, row.Declared} {
			layer := &inspection.ByLayer[i]
			switch finding {
			case "matched":
				continue
			case "missing", "mismatch":
				layer.Differences++
				steps.Compare = append(steps.Compare, layer.Label)
				if finding == "missing" {
					steps.Missing = append(steps.Missing, layer.Label)
				} else {
					steps.Mismatch = append(steps.Mismatch, layer.Label)
				}
			case Unknown:
				if len(inputs[row.Position-1].Wire) == 0 {
					layer.Absent++
					steps.RefreshReason = "No receipt"
				} else {
					layer.Inconclusive++
					steps.RefreshReason = "Inconclusive checks"
				}
				layer.Refresh++
			case v5.Stale:
				layer.Expired++
				layer.Refresh++
				steps.RefreshReason = "Expired receipt"
			default:
				return StructureInspection{}, ErrInvalidView
			}
			if finding == Unknown || finding == v5.Stale {
				steps.Refresh = append(steps.Refresh, layer.Label)
			}
			layer.Positions = append(layer.Positions, LayerFinding{Position: row.Position, Finding: finding})
		}
		// Count by position, never by summing the independent layer totals.
		work := &inspection.Work
		switch {
		case len(steps.Compare) > 0 && len(steps.Refresh) > 0:
			work.Both = append(work.Both, row.Position)
		case len(steps.Compare) > 0:
			work.CompareOnly = append(work.CompareOnly, row.Position)
		case len(steps.Refresh) > 0:
			work.RefreshOnly = append(work.RefreshOnly, row.Position)
		default:
			return StructureInspection{}, ErrInvalidView
		}
		inspection.ByPosition[row.Position] = steps
	}
	for i := range inspection.ByLayer {
		layer := &inspection.ByLayer[i]
		layer.Assessed = inspection.Total - layer.Refresh
	}
	return inspection, nil
}

func inspectStructure(c TopologyRead, fleet v5.FleetStateView, inputs []TopologyInput, includeRows bool) (StructureInspection, error) {
	if !c.IncludeForward || !c.IncludeDeclared {
		return StructureInspection{}, ErrUnavailable
	}
	_, rows, err := projectTopologyRows(c, fleet, inputs, v5.DecodeNativeDeclared, v5.NativeDeclared.Review,
		v5.NativeStructureReview{Finding: Unknown})
	if err != nil {
		return StructureInspection{}, err
	}
	result := StructureInspection{StructureSummary: StructureSummary{Total: len(rows), RecheckAt: c.ValidUntil.UTC()}}
	for i, row := range rows {
		// An absent slot is explicit. Never let a future or unbounded
		// receipt become eligible during delivery of the summary.
		if len(inputs[i].Wire) != 0 && row.RecheckAt.IsZero() && row.Finding != v5.Stale {
			return StructureInspection{}, ErrInvalidView
		}
		if !row.RecheckAt.IsZero() && row.RecheckAt.Before(result.RecheckAt) {
			result.RecheckAt = row.RecheckAt
		}
		result.Nodes.add(row.Finding)
		// Expired or absent samples carry no historical layer values.
		if row.Finding == v5.Stale || row.Input == "" {
			row.Input, row.Ingress, row.Forward, row.Declared = row.Finding, row.Finding, row.Finding, row.Finding
		}
		result.Input.add(row.Input)
		result.Ingress.add(row.Ingress)
		result.Forward.add(row.Forward)
		result.Declared.add(row.Declared)
		if includeRows && row.Finding != "matched" {
			check := StructureCheck{Position: i + 1, Input: row.Input, Ingress: row.Ingress, Forward: row.Forward, Declared: row.Declared,
				Difference: row.Finding == "missing" || row.Finding == "mismatch",
				Refresh:    row.Finding == v5.Stale || row.Input == Unknown || row.Ingress == Unknown || row.Forward == Unknown || row.Declared == Unknown}
			if check.Refresh {
				result.Refresh++
			}
			result.Affected = append(result.Affected, check)
		}
	}
	return result, nil
}
