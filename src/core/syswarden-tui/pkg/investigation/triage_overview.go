package investigation

import (
	"fmt"
	"slices"
)

var overviewRows = [...]string{"L4", "L7", "Other exact", "Uncertain"}

func overviewLayer(layer string) string {
	switch triageSummaryLayer(layer) {
	case "L4", "L7":
		return layer
	case "Uncertain":
		return "Uncertain"
	default:
		return "Other exact"
	}
}

// Count only the current filter. Use the same stable receipt ordering for
// the displayed instant and the drill-down target, even across tied groups.
type overviewRow struct {
	events, stale, priority, unrated int
	latest                           triagePosition
}

func (p *triagePage) overview() map[string]overviewRow {
	p.timelineFocus()
	rows := make(map[string]overviewRow, len(overviewRows))
	for _, pos := range p.ordered {
		e := p.visible[pos.group].events[pos.event]
		name := overviewLayer(e.Layer)
		row := rows[name]
		if row.events == 0 {
			row.latest = pos
		}
		row.events++
		if e.Receipt == "stale" {
			row.stale++
		}
		if e.Severity == "high" || e.Severity == "critical" {
			row.priority++
		} else if !slices.Contains(exactTriageSeverities(), e.Severity) {
			row.unrated++
		}
		rows[name] = row
	}
	return rows
}

func (p *triagePage) overviewLines(lines []string) []string {
	lines = append(lines, "Alert overview  /  Matching receipts by detection layer")
	const format = "%-14s %6v %5v %5v %8v   %s"
	lines = append(lines, fmt.Sprintf(format, "  Layer", "Events", "Stale", "High+", "Unrated", "Latest receipt (UTC)"))
	rows := p.overview()
	for _, name := range overviewRows {
		row := rows[name]
		mark, last := "  ", "-"
		if p.summaryLayer == name {
			mark = "> "
		}
		if row.events > 0 {
			last = p.visible[row.latest.group].events[row.latest.event].ReceivedAt
		}
		lines = append(lines, fmt.Sprintf(format, mark+name, row.events, row.stale, row.priority, row.unrated, last))
	}
	note := "High+ includes exact high and critical. Unrated means no exact severity."
	if p.matches == 0 {
		note = "No matching receipts. Coverage and gaps still describe the entire page."
	}
	return append(lines, "", note)
}

func (p *triagePage) pickOverview(forward bool) {
	rows := p.overview()
	i, step := slices.Index(overviewRows[:], p.summaryLayer), 1
	if !forward {
		step = -1
		if i < 0 {
			i = len(overviewRows)
		}
	}
	for i += step; i >= 0 && i < len(overviewRows); i += step {
		if name := overviewRows[i]; rows[name].events > 0 {
			p.summaryLayer = name
			return
		}
	}
}

func (p *triagePage) openOverview() {
	if row := p.overview()[p.summaryLayer]; row.events > 0 {
		p.group, p.event = row.latest.group, row.latest.event
		p.hidden, p.summaryLayer = "", ""
		p.timeline, p.expanded, p.mode = true, true, showEvents
	}
}
