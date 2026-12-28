package investigation

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

type triageMode uint8

const (
	showEvents triageMode = iota
	showTimeline
	showLayerSummary
	showSeverityGaps
	showFilterExplanation
	showReceiptContext
	showReceiptAges
	showOverview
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
	if p.mode == showOverview {
		return p.overviewLines(lines)
	}
	if p.mode == showReceiptAges {
		return p.ageLines(lines)
	}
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

// Use the historical assessment second even if display is delayed. Keep
// stale receipts in the same band as the other matching observations.
func (p *triagePage) ageLines(lines []string) []string {
	var rows [5]struct{ total, stale int }
	for _, g := range p.visible {
		for i, at := range g.received {
			band := p.ageBand(at)
			rows[band].total++
			if g.events[i].Receipt == "stale" {
				rows[band].stale++
			}
		}
	}
	lines = append(lines, "Receipt age at snapshot | Stale is included in each total")
	const format = "%-18s %7v %7v   %s"
	lines = append(lines, fmt.Sprintf(format, "Age", "Rows", "Stale", "Share of matches"))
	for i, label := range receiptAgeLabels {
		if p.summaryAge == i+1 {
			label = "> " + label
		} else if p.summaryAge != 0 {
			label = "  " + label
		}
		row := rows[i]
		n := 0
		if p.matches > 0 {
			n = (row.total*28 + p.matches/2) / p.matches
		}
		lines = append(lines, fmt.Sprintf(format, label, row.total, row.stale, strings.Repeat("#", n)))
	}
	if p.matches == 0 {
		lines = append(lines, "No matching receipts.")
	}
	return lines
}

var receiptAgeLabels = [...]string{"Under 1m", "1m to <5m", "5m to <1h", "1h to <24h", "24h or more"}

func (p *triagePage) ageBand(at time.Time) int {
	seconds := p.frame.At - at.Unix()
	for i, limit := range triageWindows[1:] {
		if seconds < int64(limit/time.Second) {
			return i
		}
	}
	return len(receiptAgeLabels) - 1
}

func (p *triagePage) pickReceiptAge(forward bool) {
	var present [len(receiptAgeLabels)]bool
	for _, g := range p.visible {
		for _, at := range g.received {
			present[p.ageBand(at)] = true
		}
	}
	start, step := p.summaryAge, 1
	if !forward {
		step = -1
		if start == 0 {
			start = len(present) + 1
		}
	}
	for i := start + step; i > 0 && i <= len(present); i += step {
		if present[i-1] {
			p.summaryAge = i
			return
		}
	}
}

// Use the existing stable timeline order, including ties across groups.
func (p *triagePage) openReceiptAge() {
	if p.summaryAge == 0 {
		return
	}
	p.timelineFocus()
	for _, pos := range p.ordered {
		if p.ageBand(p.visible[pos.group].received[pos.event])+1 == p.summaryAge {
			p.group, p.event = pos.group, pos.event
			p.hidden, p.summaryAge = "", 0
			p.timeline, p.expanded, p.mode = true, true, showEvents
			return
		}
	}
}
