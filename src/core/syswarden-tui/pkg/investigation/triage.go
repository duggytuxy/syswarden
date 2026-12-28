package investigation

import (
	"fmt"
	"time"
)

// TriageView is a read-only historical page owned by one event loop. Start
// with its zero value and discard the view on logout or a change of scope.
type TriageView struct {
	scope    string
	revision uint64
	assessed int64
	last     time.Time
	page     triagePage
}

type triagePage struct {
	frame           triageFrame
	groups, visible []triageGroup
	matches, stale  int
	group, event    int
	expanded        bool
	timeline        bool
	ordered         []triagePosition
	timelineRows    int
	mode            triageMode
	options         TriageFilter
	totalStale      int
	hidden          string
	summaryLayer    string
	summaryAge      int // One-based age band, zero until the operator chooses one.
}

// Invalidate drops disclosed data on revocation or disconnection. Session
// ordering survives an invalid delivery, a clock rollback and expiry.
func (v *TriageView) Invalidate() { v.page = triagePage{} }

func (v *TriageView) advance(now time.Time) bool {
	now = now.UTC()
	if now.Unix() <= 0 || now.Unix() > triageLastSecond || now.Before(v.last) {
		v.Invalidate()
		return false
	}
	v.last = now
	if now.Unix() >= v.page.frame.Until {
		v.Invalidate()
	}
	return true
}

// Replace requires a fresh independent grant for the digest, scope, selection
// and revision. A new selection may change the order or membership of a page.
func (v *TriageView) Replace(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time) error {
	return v.replace(raw, expected, scope, selection, revision, now, triageSchemaV1)
}

// ReplaceCoverage requires a v2 grant that binds the coverage and events
// together. It shares the session ordering and focus rules of Replace.
func (v *TriageView) ReplaceCoverage(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time) error {
	return v.replace(raw, expected, scope, selection, revision, now, triageSchemaV2)
}

func (v *TriageView) replace(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time, schema string) error {
	if !v.advance(now) || v.scope != "" && v.scope != scope || revision <= v.revision {
		v.Invalidate()
		return ErrTriage
	}
	f, groups, err := decodeTriage(raw, expected, scope, selection, revision, now, schema)
	if err != nil || f.At < v.assessed {
		v.Invalidate()
		return ErrTriage
	}
	v.scope, v.revision, v.assessed = scope, revision, f.At
	p := triagePage{frame: f, groups: groups, options: v.page.options, expanded: v.page.expanded,
		mode: v.page.mode, timeline: v.page.timeline}
	p.filter(v.page.focus())
	v.page = p
	return nil
}

func (p *triagePage) focus() string {
	if p.group < 0 || len(p.visible) == 0 {
		return p.hidden
	}
	return p.visible[p.group].events[p.event].EventRef
}

// Selected returns the complete private event key only for a visible focus.
// This key grants no access to the underlying record.
func (v *TriageView) Selected(now time.Time) string {
	if !v.advance(now) || v.page.hidden != "" {
		return ""
	}
	return v.page.focus()
}

// Match the exact event, even when its bucket remains visible but the
// selected receipt falls outside the window. Keep authorized bucket order.
func (p *triagePage) filter(key string) {
	p.ordered = nil
	p.summaryLayer, p.summaryAge = "", 0
	p.timelineRows = 0
	p.visible = p.visible[:0]
	p.matches, p.stale, p.totalStale = 0, 0, 0
	p.group, p.event, p.hidden = -1, 0, ""
	for _, source := range p.groups {
		p.totalStale += source.stale
		g := p.options.subset(source, p.frame.At)
		if key != "" {
			for _, e := range source.events {
				if e.EventRef == key {
					p.hidden = key
					break
				}
			}
			for i, e := range g.events {
				if e.EventRef == key {
					p.group, p.event, p.hidden = len(p.visible), i, ""
					break
				}
			}
		}
		if len(g.events) > 0 {
			p.visible = append(p.visible, g)
			p.matches += len(g.events)
			p.stale += g.stale
		}
	}
	if p.group < 0 && p.hidden == "" {
		// Never silently rebind an expanded event to its replacement.
		p.expanded = false
		if p.mode == showReceiptContext {
			p.mode = showEvents
		}
		if len(p.visible) > 0 {
			p.group = 0
		}
	}
}

// Key handles navigation only. An explicit movement may replace a hidden
// selection. Escape keeps the focused event when returning to the group list.
func (v *TriageView) Key(key string, now time.Time) {
	if !v.advance(now) || v.page.frame.Revision == 0 {
		return
	}
	p := &v.page
	if p.options.key(key) {
		p.filter(p.focus())
		return
	}
	if key == "c" && p.mode == showEvents && p.group >= 0 && p.expanded {
		p.mode = showReceiptContext
		return
	}
	if p.mode == showReceiptContext {
		switch key {
		case "esc", "c":
			p.mode = showEvents
		case "up", "k", "down", "j":
			if p.group >= 0 {
				p.stepWithinContext(key == "down" || key == "j")
			}
		case "home", "end":
			if p.group >= 0 {
				p.contextEdge(key == "end")
			}
		case "b", "n":
			if p.timeline && p.group >= 0 {
				p.stepDetail(key == "n")
			}
		}
		return
	}
	if p.mode == showReceiptAges {
		switch key {
		case "[", "]":
			p.pickReceiptAge(key == "]")
			return
		case "enter":
			p.openReceiptAge()
			return
		}
	}
	if p.mode == showOverview {
		switch key {
		case "[", "]":
			p.pickOverview(key == "]")
			return
		case "enter":
			p.openOverview()
			return
		}
	}
	if p.mode == showLayerSummary {
		switch key {
		case "[", "]":
			p.pickSummaryLayer(key == "]")
			return
		case "enter":
			p.openSummaryLayer()
			return
		}
	}
	if key == "o" || key == "g" || key == "f" || key == "m" || key == "v" {
		p.summaryLayer, p.summaryAge = "", 0
		mode := showLayerSummary
		if key == "v" {
			mode = showOverview
		} else if key == "m" {
			mode = showReceiptAges
		}
		if key == "g" {
			mode = showSeverityGaps
		} else if key == "f" {
			mode = showFilterExplanation
		}
		if p.mode == mode {
			mode = showEvents
		}
		p.mode = mode
		return
	}
	if p.mode != showEvents {
		if key == "esc" {
			p.summaryLayer, p.summaryAge = "", 0
			p.mode = showEvents
		}
		return
	}
	inTimeline := p.timeline && (!p.expanded || p.group < 0)
	if key == "i" {
		p.timeline, p.expanded = !inTimeline, false
		return
	}
	if p.expanded && p.timeline && p.group >= 0 && (key == "b" || key == "n") {
		p.stepDetail(key == "n")
		return
	}
	if inTimeline {
		p.timelineKey(key)
		return
	}
	switch key {
	case "enter":
		if p.group >= 0 {
			p.expanded = true
		}
	case "esc":
		p.expanded = false
	case "up", "k", "down", "j":
		if len(p.visible) == 0 {
			return
		}
		step := 1
		if key == "up" || key == "k" {
			step = -1
		}
		if p.expanded && p.group >= 0 {
			p.event = max(0, min(p.event+step, len(p.visible[p.group].events)-1))
			return
		}
		next := max(0, min(p.group+step, len(p.visible)-1))
		if next != p.group {
			p.group, p.event, p.hidden, p.expanded = next, 0, "", false
		}
	}
}

func triageWindow(selected, total, space int) (int, int) {
	count := min(total, space)
	first := max(0, min(selected-count/2, total-count))
	return first, first + count
}

func (g triageGroup) receiptRange() string {
	return "  First " + g.first.Format(time.RFC3339Nano) + "  Last " + g.last.Format(time.RFC3339Nano)
}

func (p *triagePage) groupLines(lines []string, width, height int) []string {
	if p.hidden != "" {
		lines = append(lines, "Selection hidden. Press x to reset filters or Up/Down to select a group.")
	}
	if len(p.visible) == 0 {
		return append(lines, "No matching events on this page.")
	}
	header := "  #    Layer          Severity              Events Stale"
	stride := 2
	if width >= 120 {
		header += " First                          Last"
		stride = 1
	}
	lines = append(lines, header)
	start, end := triageWindow(p.group, len(p.visible), (height-len(lines))/stride)
	for i := start; i < end; i++ {
		g := p.visible[i]
		e := g.events[0]
		mark := " "
		if i == p.group {
			mark = ">"
		}
		row := fmt.Sprintf("%s %4d %-14s %-21s %6d %5d", mark, i+1, e.Layer, e.Severity, len(g.events), g.stale)
		if stride == 1 {
			lines = append(lines, fmt.Sprintf("%s %-30s %s", row, g.first.Format(time.RFC3339Nano), g.last.Format(time.RFC3339Nano)))
		} else {
			lines = append(lines, row, g.receiptRange())
		}
	}
	return lines
}

func (p *triagePage) eventLines(lines []string, height int) []string {
	g := p.visible[p.group]
	e := g.events[p.event]
	lines = append(lines, fmt.Sprintf("Group %d | %s | %s | Events %d | Stale %d", p.group+1, e.Layer, e.Severity, len(g.events), g.stale),
		g.receiptRange(), "  #    Received at                    Receipt")
	start, end := triageWindow(p.event, len(g.events), height-len(lines))
	for i := start; i < end; i++ {
		mark := " "
		if i == p.event {
			mark = ">"
		}
		e := g.events[i]
		lines = append(lines, fmt.Sprintf("%s %4d %-30s %s", mark, i+1, e.ReceivedAt, e.Receipt))
	}
	return lines
}

// Coverage describes all peers on the authorized page, independent of
// the event filter, focused group and optional assessment request.
func (c *triageCoverage) appendLines(lines []string) []string {
	status := "unknown"
	reported := c.NotRequested + c.Deferred
	if reported > 0 {
		status = "reduced coverage"
	}
	lines = append(lines, fmt.Sprintf("Historical coverage by peer | eBPF: %s | Reporting %d/%d", status, reported, reported+c.Missing),
		fmt.Sprintf("Assessments | Missing %d | Not requested %d | Deferred %d", c.Missing, c.NotRequested, c.Deferred),
		"Source           Observed  Degraded  Unavailable  Unknown")
	for _, row := range c.sources() {
		s := row.counts
		lines = append(lines, fmt.Sprintf("%-15s  %8d  %8d  %11d  %7d", row.name, s.Observed, s.Degraded, s.Unavailable, s.Unknown))
	}
	return append(lines, "")
}

func (p *triagePage) header() []string {
	f := p.frame
	lines := []string{
		"SYSwarden | Fleet triage | READ ONLY | Historical | Current enforcement unknown",
		fmt.Sprintf("Fleet %s | Peers %d | Gaps %d | %s", f.Group, f.Peers, f.Gaps, p.options.layerLabel()),
		fmt.Sprintf("Events %d/%d | Groups %d/%d | Receipt times in UTC | Stale receipts %d", p.matches, len(f.Events), len(p.visible), len(p.groups), p.stale),
		"Read " + time.Unix(f.At, 0).UTC().Format(time.RFC3339) + " | Expires " + time.Unix(f.Until, 0).UTC().Format(time.RFC3339),
	}
	if p.options != (TriageFilter{}) {
		lines = append(lines, p.options.summary()+fmt.Sprintf(" | Page stale %d", p.totalStale))
	}
	lines = append(lines, "")
	if f.Coverage != nil {
		lines = f.Coverage.appendLines(lines)
	}
	// Reuse the blank separator to fit all seven rows at 80x24.
	switch p.mode {
	case showSeverityGaps:
		lines[len(lines)-1] = "Severity gaps by layer | Stale counts ratings regardless of receipt age"
	case showFilterExplanation:
		lines[len(lines)-1] = "Filter explanation | Each hidden receipt counts under its first failed filter"
	}
	return lines
}

// Lines checks expiry even on resize. Row numbers are local to the visible
// list. Keep the opaque event, bucket and selection digests off the screen.
func (v *TriageView) Lines(width, height int, now time.Time) []string {
	v.advance(now)
	v.page.timelineRows = 0
	if width < 1 || height < 1 {
		return nil
	}
	if width < 80 || height < 24 {
		const prompt = "Resize to 80x24"
		return []string{prompt[:min(width, len(prompt))]}
	}
	p := &v.page
	if p.frame.Revision == 0 {
		return []string{"SYSwarden | READ ONLY | Fleet triage unavailable"}
	}
	lines := p.header()
	if p.mode == showReceiptContext {
		return p.receiptContextLines(lines)
	}
	if p.mode == showOverview {
		return append(p.summaryLines(lines), "[ ] Pick  Enter Latest receipt  v/Esc Back  2-7/u/t s/w/r Filters  x Reset")
	}
	if p.mode == showLayerSummary {
		hint := "[ ] Pick layer  Esc Back  2-7/u Layer  t L4/L7  s Sev w Window r Stale x Reset"
		if p.summaryLayer != "" {
			hint = "[ ] " + p.summaryLayer + "  Enter Latest receipt  Esc Back  2-7/u/t s/w/r Filters x Reset"
		}
		return append(p.summaryLines(lines), hint)
	}
	if p.mode == showReceiptAges {
		return append(p.summaryLines(lines), "[ ] Pick age  Enter Latest receipt  m/Esc Back  2-7/u/t s/w/r Filters x Reset")
	}
	if p.mode != showEvents {
		return append(p.summaryLines(lines), "o/g/f View Esc Back 2-7 Layer u Uncertain t L4/L7 s Sev w Window r Stale x Reset")
	}
	move := "Up/Down Move  Enter Events  v Overview  o Summary  g Gaps  f Explain filters"
	if p.expanded && p.group >= 0 {
		move = "Up/Down k/j Move  c Context  Esc Back  o/g/f Views"
		if p.timeline {
			lines = append(lines, fmt.Sprintf("Timeline receipt %d of %d | Newest first", p.timelineFocus()+1, p.matches))
			move = "b Previous  n Next  Up/Down Within group  c Context  Esc Timeline  o/g/f Views"
		}
		lines = p.eventLines(lines, height-2)
	} else if p.timeline {
		lines = p.timelineLines(lines, width, height-2)
		move = "Up/Down k/j PgUp/PgDn [ ] Prev/Next stale Enter Events Esc Back Home/End o/g/f"
	} else {
		lines = p.groupLines(lines, width, height-2)
	}
	return append(lines, move, "2-7 Layer u Uncertain t L4/L7 s Sev w Window r Stale x Reset i Timeline m Ages")
}
