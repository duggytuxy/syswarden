package investigation

import (
	"fmt"
	"slices"
)

// Summarize only visible events. Source coverage and collector gaps always
// refer to the full grant. Stale is a subset of Events, not another severity.
func (p *triagePage) summaryLines(lines []string) []string {
	layers := [...]string{"L2", "L3", "L4", "L5", "L6", "L7", "Uncertain"}
	type totals struct {
		events, stale, critical, high, medium, low, info, uncertain int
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
		}
		rows[layer] = row
	}
	const format = "%-10s %6v %5v %8v %4v %6v %4v %4v %9v"
	lines = append(lines, fmt.Sprintf(format, "Layer", "Events", "Stale", "Critical", "High", "Medium", "Low", "Info", "Uncertain"))
	for _, layer := range layers {
		r := rows[layer]
		lines = append(lines, fmt.Sprintf(format, layer, r.events, r.stale, r.critical, r.high, r.medium, r.low, r.info, r.uncertain))
	}
	return lines
}
