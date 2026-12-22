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
