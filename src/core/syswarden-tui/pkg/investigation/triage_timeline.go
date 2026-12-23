package investigation

import (
	"fmt"
	"slices"
)

type triagePosition struct{ group, event int }

// Keep one focus for groups, expanded receipts and the timeline. Cache only
// positions within the current filtered page. A replacement or filter change
// invalidates all positions, even when the selected event survives.
func (p *triagePage) timelineFocus() int {
	if p.ordered == nil {
		positions := make(map[string]triagePosition, p.matches)
		for i, g := range p.visible {
			for j, e := range g.events {
				positions[e.EventRef] = triagePosition{i, j}
			}
		}
		// Traverse the original page so ties across groups retain the
		// authorized order. Compare instants, including fractional seconds.
		p.ordered = make([]triagePosition, 0, p.matches)
		for _, e := range p.frame.Events {
			if pos, ok := positions[e.EventRef]; ok {
				p.ordered = append(p.ordered, pos)
			}
		}
		slices.SortStableFunc(p.ordered, func(a, b triagePosition) int {
			return p.visible[b.group].received[b.event].Compare(p.visible[a.group].received[a.event])
		})
	}
	return slices.Index(p.ordered, triagePosition{p.group, p.event})
}

func (p *triagePage) timelineKey(key string) {
	switch key {
	case "esc":
		p.timeline, p.expanded = false, false
	case "enter":
		if p.group >= 0 {
			p.expanded = true
		}
	case "pgup", "pgdown":
		// Only a rendered timeline can define a page. Hidden focus starts
		// at the near edge of the newly filtered set without wrapping.
		if p.timelineRows < 1 || p.matches == 0 {
			return
		}
		i := p.timelineFocus()
		switch {
		case i < 0 && key == "pgup":
			i = p.matches - 1
		case i < 0:
			i = 0
		case key == "pgup":
			i = max(0, i-p.timelineRows)
		default:
			i = min(p.matches-1, i+p.timelineRows)
		}
		p.group, p.event = p.ordered[i].group, p.ordered[i].event
		p.hidden, p.expanded = "", false
	case "[", "]":
		p.moveStale(key == "]")
	case "home", "end", "up", "k", "down", "j":
		if p.matches == 0 {
			return
		}
		i := p.timelineFocus()
		switch key {
		case "home":
			i = 0
		case "end":
			i = p.matches - 1
		case "up", "k":
			i = max(0, i-1)
		case "down", "j":
			i = min(p.matches-1, i+1)
		}
		p.group, p.event = p.ordered[i].group, p.ordered[i].event
		p.hidden, p.expanded = "", false
	}
}

// A zero height requests every matching receipt for standalone text. The
// terminal version keeps each receipt together when it needs two lines.
func (p *triagePage) timelineLines(lines []string, width, height int) []string {
	lines = append(lines, "Timeline | Newest receipts first | Occurrence order unknown")
	if p.hidden != "" {
		lines = append(lines, "Selection hidden. Press x to reset filters or Up/Down to select a receipt.")
	}
	if p.matches == 0 {
		return append(lines, "No matching events on this page.")
	}
	const format = "%s %4v %-30s %-7s %5v %5v"
	header := fmt.Sprintf(format, " ", "#", "Received at", "Receipt", "Group", "Event")
	stride := 2
	if width >= 120 {
		header += "  Layer           Severity"
		stride = 1
	}
	lines = append(lines, header)
	selected := p.timelineFocus()
	start, end := 0, p.matches
	if height > 0 {
		start, end = triageWindow(selected, p.matches, (height-len(lines))/stride)
		p.timelineRows = end - start
	}
	for i := start; i < end; i++ {
		pos := p.ordered[i]
		e := p.visible[pos.group].events[pos.event]
		mark := " "
		if height > 0 && i == selected {
			mark = ">"
		}
		row := fmt.Sprintf(format, mark, i+1, e.ReceivedAt, e.Receipt, pos.group+1, pos.event+1)
		if stride == 1 {
			lines = append(lines, fmt.Sprintf("%s  %-14s  %s", row, e.Layer, e.Severity))
		} else {
			lines = append(lines, row, "       Layer "+e.Layer+" | Severity "+e.Severity)
		}
	}
	return lines
}

// Jump within the filtered timeline without changing filters, wrapping or
// disclosing excluded rows. A failed movement preserves even hidden focus.
func (p *triagePage) moveStale(forward bool) {
	if p.stale == 0 {
		return
	}
	i := p.timelineFocus()
	step := 1
	if !forward {
		step = -1
	}
	if p.hidden != "" || i < 0 {
		i = -1
		if !forward {
			i = len(p.ordered)
		}
	}
	for i += step; i >= 0 && i < len(p.ordered); i += step {
		pos := p.ordered[i]
		if p.visible[pos.group].events[pos.event].Receipt == "stale" {
			p.group, p.event = pos.group, pos.event
			p.hidden, p.expanded = "", false
			return
		}
	}
}

// Step between adjacent visible receipts while preserving the expanded
// view. Up and Down continue to move within the current group.
func (p *triagePage) stepDetail(next bool) {
	i := p.timelineFocus()
	if i < 0 {
		return
	}
	if next {
		i++
	} else {
		i--
	}
	if i >= 0 && i < len(p.ordered) {
		p.group, p.event = p.ordered[i].group, p.ordered[i].event
	}
}

// Skip other groups without changing the global timeline. Preserve page
// order on ties and stay at the edge instead of selecting another group.
func (p *triagePage) stepWithinContext(older bool) {
	i := p.timelineFocus()
	if i < 0 {
		return
	}
	step := -1
	if older {
		step = 1
	}
	for j := i + step; j >= 0 && j < len(p.ordered); j += step {
		if next := p.ordered[j]; next.group == p.group {
			p.event = next.event
			return
		}
	}
}

// Keep the first or last visible receipt within the selected group.
// Equal times use the same stable page order as single-step movement.
func (p *triagePage) contextEdge(oldest bool) {
	p.timelineFocus()
	for _, pos := range p.ordered {
		if pos.group == p.group {
			p.event = pos.event
			if !oldest {
				return
			}
		}
	}
}

// receiptContextLines only compares receipts left in the visible selection.
// The full-page peer coverage in the header is independent of these counts.
func (p *triagePage) receiptContextLines(lines []string) []string {
	if p.hidden != "" || p.group < 0 {
		return append(lines, "Selection hidden. Press x to reset filters or Esc to leave context.")
	}
	g := p.visible[p.group]
	e := g.events[p.event]
	inside, tied := 0, 0
	for i, other := range p.visible {
		if i == p.group {
			continue
		}
		for _, at := range other.received {
			switch {
			case at.Equal(g.first) || at.Equal(g.last):
				tied++
			case at.After(g.first) && at.Before(g.last):
				inside++
			}
		}
	}
	// Count only this group's visible arrivals at each exact instant.
	// The ordered positions also preserve ties across interleaved groups.
	p.timelineFocus()
	instants, peak, run := 0, 0, 0
	last := g.first
	for _, pos := range p.ordered {
		if pos.group != p.group {
			continue
		}
		at := g.received[pos.event]
		if run == 0 || !last.Equal(at) {
			last, run = at, 0
			instants++
		}
		run++
		peak = max(peak, run)
	}
	keys := "Up/Down Newer/older in group  Home/End Edges  c/Esc Back"
	if p.timeline {
		keys = "b Previous  n Next  " + keys
	}
	return append(lines,
		fmt.Sprintf("Observation and context | Group %d | Event %d", p.group+1, p.event+1),
		fmt.Sprintf("Layer %s | Severity %s | Receipt %s", e.Layer, e.Severity, e.Receipt),
		fmt.Sprintf("Visible group | Receipts %d | Stale %d | Instants %d | Peak %d", len(g.events), g.stale, instants, peak),
		"Selected receipt (UTC) "+e.ReceivedAt,
		g.receiptRange(),
		fmt.Sprintf("Other visible groups | Inside %d | Tied at either endpoint %d", inside, tied),
		"Equal times cannot establish order. Overlap cannot establish a shared cause.",
		keys)
}
