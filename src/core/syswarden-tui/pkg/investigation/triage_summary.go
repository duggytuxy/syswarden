package investigation

import (
	"fmt"
	"slices"
	"strings"
)

type triageSummaryMode uint8

const (
	showEvents triageSummaryMode = iota
	showLayerSummary
	showSeverityGaps
)

// Summarize only visible events. Source coverage and collector gaps always
// refer to the full grant. Stale is a subset of Events, not another severity.
func (p *triagePage) summaryLines(lines []string) []string {
	layers := [...]string{"L2", "L3", "L4", "L5", "L6", "L7", "Uncertain"}
	type totals struct {
		events, stale, critical, high, medium, low, info, uncertain         int
		partial, staleRating, missing, unavailable, rejected, notApplicable int
	}
	rows := make(map[string]totals, len(layers))
	for _, g := range p.visible {
		first := g.events[0]
		layer := first.Layer
		if !slices.Contains(layers[:6], layer) {
			layer = "Uncertain"
		}
		row := rows[layer]
		n := len(g.events)
		row.events += n
		row.stale += g.stale
		switch first.Severity {
		case "critical":
			row.critical += n
		case "high":
			row.high += n
		case "medium":
			row.medium += n
		case "low":
			row.low += n
		case "informational":
			row.info += n
		default:
			row.uncertain += n
			// Each checked bucket has a single severity including its qualifier.
			state, _, _ := strings.Cut(first.Severity, "/")
			switch state {
			case "partial":
				row.partial += n
			case "stale":
				row.staleRating += n
			case "missing":
				row.missing += n
			case "unavailable":
				row.unavailable += n
			case "rejected":
				row.rejected += n
			case "not_applicable":
				row.notApplicable += n
			}
		}
		rows[layer] = row
	}
	if p.mode == showSeverityGaps {
		const format = "%-10s %5v %7v %5v %7v %11v %8v %14v"
		lines = append(lines, fmt.Sprintf(format, "Layer", "Total", "Partial", "Stale", "Missing", "Unavailable", "Rejected", "Not applicable"))
		for _, layer := range layers {
			r := rows[layer]
			lines = append(lines, fmt.Sprintf(format, layer, r.uncertain, r.partial, r.staleRating, r.missing, r.unavailable, r.rejected, r.notApplicable))
		}
		return lines
	}
	const format = "%-10s %6v %5v %8v %4v %6v %4v %4v %9v"
	lines = append(lines, fmt.Sprintf(format, "Layer", "Events", "Stale", "Critical", "High", "Medium", "Low", "Info", "Uncertain"))
	for _, layer := range layers {
		r := rows[layer]
		lines = append(lines, fmt.Sprintf(format, layer, r.events, r.stale, r.critical, r.high, r.medium, r.low, r.info, r.uncertain))
	}
	return lines
}
