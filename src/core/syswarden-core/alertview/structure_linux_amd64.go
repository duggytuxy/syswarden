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
	if !c.IncludeForward || !c.IncludeDeclared {
		return StructureSummary{}, ErrUnavailable
	}
	_, rows, err := projectTopologyRows(c, fleet, inputs, v5.DecodeNativeDeclared, v5.NativeDeclared.Review,
		v5.NativeStructureReview{Finding: Unknown})
	if err != nil {
		return StructureSummary{}, err
	}
	result := StructureSummary{Total: len(rows), RecheckAt: c.ValidUntil.UTC()}
	for i, row := range rows {
		// An absent slot is explicit. Never let a future or unbounded
		// receipt become eligible during delivery of the summary.
		if len(inputs[i].Wire) != 0 && row.RecheckAt.IsZero() && row.Finding != v5.Stale {
			return StructureSummary{}, ErrInvalidView
		}
		if !row.RecheckAt.IsZero() && row.RecheckAt.Before(result.RecheckAt) {
			result.RecheckAt = row.RecheckAt
		}
		result.Nodes.add(row.Finding)
		if row.Finding == v5.Stale {
			result.Input.add(v5.Stale)
			result.Ingress.add(v5.Stale)
		} else {
			result.Input.add(row.Input)
			result.Ingress.add(row.Ingress)
		}
		result.Forward.add(row.Forward)
		result.Declared.add(row.Declared)
	}
	return result, nil
}
