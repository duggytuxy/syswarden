package investigation

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// TriageFilter only narrows an already authorized page. The zero value
// shows every receipt. A filter never grants access to source coverage.
type TriageFilter struct {
	limited, staleOnly bool
	mode               triageMode
	layer, severity    string
	window             time.Duration
}

// Only exact classifications and ratings match a named layer or severity.
var triageLayers = [...]string{"L2", "L3", "L4", "L5", "L6", "L7", "uncertain"}
var triageSeverities = [...]string{"", "critical", "high", "medium", "low", "informational", "uncertain"}
var triageWindows = [...]time.Duration{0, time.Minute, 5 * time.Minute, time.Hour, 24 * time.Hour}

// ParseTriageFilter accepts each flag once. Do not silently widen a request
// when a flag is unknown or its value is not one of the keyboard choices.
func ParseTriageFilter(args []string) (TriageFilter, error) {
	var f TriageFilter
	if len(args) > 5 {
		return TriageFilter{}, ErrTriage
	}
	for _, arg := range args {
		key, value, assigned := strings.Cut(arg, "=")
		switch {
		case key == "--receipt-ages" && !assigned && f.mode == showEvents:
			f.mode = showReceiptAges
		case key == "--timeline" && !assigned && f.mode == showEvents:
			f.mode = showTimeline
		case key == "--overview" && !assigned && f.mode == showEvents:
			f.mode = showOverview
		case key == "--summary" && !assigned && f.mode == showEvents:
			f.mode = showLayerSummary
		case key == "--severity-gaps" && !assigned && f.mode == showEvents:
			f.mode = showSeverityGaps
		case key == "--explain-filters" && !assigned && f.mode == showEvents:
			f.mode = showFilterExplanation
		case key == "--l4-l7" && !assigned && !f.limited && f.layer == "":
			f.limited = true
		case key == "--layer" && !f.limited && f.layer == "" && slices.Contains(triageLayers[:], value):
			f.layer = value
		case key == "--stale-only" && !assigned && !f.staleOnly:
			f.staleOnly = true
		case key == "--severity" && f.severity == "" && slices.Contains(triageSeverities[1:], value):
			f.severity = value
		case key == "--window" && f.window == 0:
			for _, d := range triageWindows[1:] {
				if value == windowLabel(d) {
					f.window = d
					break
				}
			}
			if f.window == 0 {
				return TriageFilter{}, ErrTriage
			}
		default:
			return TriageFilter{}, ErrTriage
		}
	}
	return f, nil
}

func exactTriageSeverities() []string {
	return triageSeverities[1 : len(triageSeverities)-1]
}

func exactTriageLayers() []string {
	return triageLayers[:len(triageLayers)-1]
}

func windowLabel(d time.Duration) string {
	if d == 0 {
		return "all"
	}
	if d >= time.Hour {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return fmt.Sprintf("%dm", d/time.Minute)
}

func (f *TriageFilter) key(key string) bool {
	switch key {
	case "t":
		// A second press restores the previous layer selection.
		f.limited = !f.limited
	case "2", "3", "4", "5", "6", "7", "u":
		layer := "L" + key
		if key == "u" {
			layer = "uncertain"
		}
		if !f.limited && f.layer == layer {
			layer = ""
		}
		f.limited, f.layer = false, layer
	case "r":
		f.staleOnly = !f.staleOnly
	case "s":
		i := slices.Index(triageSeverities[:], f.severity)
		f.severity = triageSeverities[(i+1)%len(triageSeverities)]
	case "w":
		i := slices.Index(triageWindows[:], f.window)
		f.window = triageWindows[(i+1)%len(triageWindows)]
	case "x":
		*f = TriageFilter{}
	default:
		return false
	}
	return true
}

func (f TriageFilter) layerLabel() string {
	switch {
	case f.limited:
		return "L4/L7 only"
	case f.layer == "":
		return "All layers"
	case f.layer == "uncertain":
		return "Uncertain layers only"
	default:
		return f.layer + " only"
	}
}

func (f TriageFilter) summary() string {
	severity, receipts := f.severity, "all"
	if severity == "" {
		severity = "all"
	}
	if f.staleOnly {
		receipts = "stale"
	}
	return fmt.Sprintf("Severity %s | Receipts %s | Window %s", severity, receipts, windowLabel(f.window))
}

func (f TriageFilter) acceptsLayer(layer string) bool {
	switch {
	case f.limited:
		return layer == "L4" || layer == "L7"
	case f.layer == "uncertain":
		return !slices.Contains(exactTriageLayers(), layer)
	}
	return f.layer == "" || f.layer == layer
}

// A stale or partial rating stays uncertain even if its value is critical.
func (f TriageFilter) acceptsSeverity(severity string) bool {
	if f.severity == "uncertain" {
		return !slices.Contains(exactTriageSeverities(), severity)
	}
	return f.severity == "" || f.severity == severity
}

// Use whole receipt seconds, including the complete assessment second.
// The page clock, not the viewer clock, anchors the historical window.
func (f TriageFilter) subset(g triageGroup, at int64) triageGroup {
	if !f.acceptsLayer(g.events[0].Layer) || !f.acceptsSeverity(g.events[0].Severity) {
		return triageGroup{}
	}
	cutoff := int64(-1)
	if f.window != 0 {
		cutoff = at - int64(f.window/time.Second)
	}
	if g.last.Unix() <= cutoff || f.staleOnly && g.stale == 0 {
		return triageGroup{}
	}
	if g.first.Unix() > cutoff && (!f.staleOnly || g.stale == len(g.events)) {
		return g
	}
	var out triageGroup
	for i, e := range g.events {
		if g.received[i].Unix() > cutoff && (!f.staleOnly || e.Receipt == "stale") {
			out.add(e, g.received[i])
		}
	}
	return out
}
