package investigation

import (
	"fmt"
	"slices"
	"strings"
)

type triageMode uint8

const (
	showEvents triageMode = iota
	showTimeline
	showLayerSummary
	showSeverityGaps
	showFilterExplanation
	showReceiptContext
)

func triageSummaryLayer(layer string) string {
	if slices.Contains(exactTriageLayers(), layer) {
		return layer
	}
	return "Uncertain"
}

// The decoder guarantees a common layer and severity within a group.
// Count exclusions in order, then use the visible subset to account for
// the window without comparing or parsing any timestamps a second time.
func (p *triagePage) filterExplanation(lines []string, layers []string) []string {
	type counts struct{ page, shown, byLayer, bySeverity, byStaleOnly int }
	rows := make(map[string]counts, len(layers))
	for _, g := range p.groups {
		e := g.events[0]
		layer := triageSummaryLayer(e.Layer)
		r := rows[layer]
		n := len(g.events)
		r.page += n
		switch {
		case !p.options.acceptsLayer(e.Layer):
			r.byLayer += n
		case !p.options.acceptsSeverity(e.Severity):
			r.bySeverity += n
		case p.options.staleOnly:
			r.byStaleOnly += n - g.stale
		}
		rows[layer] = r
	}
	for _, g := range p.visible {
		layer := triageSummaryLayer(g.events[0].Layer)
		r := rows[layer]
		r.shown += len(g.events)
		rows[layer] = r
	}
	const format = "%-10s %6v %6v %7v %9v %9v %10v %7v"
	lines = append(lines, fmt.Sprintf(format, "Layer", "Page", "Shown", "Hidden", "By layer", "Severity", "Stale-only", "Window"))
	for _, layer := range layers {
		r := rows[layer]
		hidden := r.page - r.shown
		byWindow := hidden - r.byLayer - r.bySeverity - r.byStaleOnly
		lines = append(lines, fmt.Sprintf(format, layer, r.page, r.shown, hidden, r.byLayer, r.bySeverity, r.byStaleOnly, byWindow))
	}
	return lines
}

// Only the explicit explanation includes hidden events by layer. Source
// coverage and collector gaps always refer to the full grant.
func (p *triagePage) summaryLines(lines []string) []string {
	layers := triageLayers
	layers[len(layers)-1] = "Uncertain"
	if p.mode == showFilterExplanation {
		return p.filterExplanation(lines, layers[:])
	}
	type totals struct {
		events, stale, critical, high, medium, low, info, uncertain         int
		partial, staleRating, missing, unavailable, rejected, notApplicable int
	}
	rows := make(map[string]totals, len(layers))
	for _, g := range p.visible {
		first := g.events[0]
		layer := triageSummaryLayer(first.Layer)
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
		label := layer
		if p.summaryLayer != "" {
			label = " " + layer
			if layer == p.summaryLayer {
				label = ">" + layer
			}
		}
		lines = append(lines, fmt.Sprintf(format, label, r.events, r.stale, r.critical, r.high, r.medium, r.low, r.info, r.uncertain))
	}
	return lines
}

// Pick only populated layers. Moving this cursor must not replace the
// selected event or widen filters. The text reader has no cursor.
func (p *triagePage) pickSummaryLayer(forward bool) {
	layers := triageLayers
	layers[len(layers)-1] = "Uncertain"
	present := make(map[string]bool, len(layers))
	for _, g := range p.visible {
		present[triageSummaryLayer(g.events[0].Layer)] = true
	}
	i := slices.Index(layers[:], p.summaryLayer)
	step := 1
	if !forward {
		step = -1
		if i < 0 {
			i = len(layers)
		}
	}
	for i += step; i >= 0 && i < len(layers); i += step {
		if present[layers[i]] {
			p.summaryLayer = layers[i]
			return
		}
	}
}

// Commit an explicit choice in receipt order. Equal times preserve the
// original authorized order. A filter change or replacement clears the pick.
func (p *triagePage) openSummaryLayer() {
	if p.summaryLayer == "" {
		return
	}
	p.timelineFocus()
	for _, pos := range p.ordered {
		if triageSummaryLayer(p.visible[pos.group].events[pos.event].Layer) == p.summaryLayer {
			p.group, p.event = pos.group, pos.event
			p.hidden, p.summaryLayer = "", ""
			p.timeline, p.expanded, p.mode = true, true, showEvents
			return
		}
	}
}
