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
	mode               triageSummaryMode
	severity           string
	window             time.Duration
}

// Preserve the distinction between an exact rating and all other states.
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
		case key == "--summary" && !assigned && f.mode == showEvents:
			f.mode = showLayerSummary
		case key == "--severity-gaps" && !assigned && f.mode == showEvents:
			f.mode = showSeverityGaps
		case key == "--l4-l7" && !assigned && !f.limited:
			f.limited = true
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
		f.limited = !f.limited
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

// A stale or partial rating stays uncertain even if its value is critical.
// The wire decoder checks that layer and rating agree throughout the bucket.
func (f TriageFilter) accepts(e triageEvent) bool {
	if f.limited && e.Layer != "L4" && e.Layer != "L7" {
		return false
	}
	if f.severity == "uncertain" {
		return !slices.Contains(exactTriageSeverities(), e.Severity)
	}
	return f.severity == "" || f.severity == e.Severity
}

// Use whole receipt seconds, including the complete assessment second.
// The page clock, not the viewer clock, anchors the historical window.
func (f TriageFilter) subset(g triageGroup, at int64) triageGroup {
	if !f.accepts(g.events[0]) {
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
