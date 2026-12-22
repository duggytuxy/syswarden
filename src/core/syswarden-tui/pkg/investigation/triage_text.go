package investigation

import (
	"fmt"
	"strings"
	"time"
)

// TriageText renders a complete, expanded page for the standalone reader.
// Group and event ordinals refer to this rendering only. Opaque keys do not
// leave the process. Reauthorize the exact frame before each delivery.
func TriageText(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time, limited bool) (string, error) {
	return TriageFilter{limited: limited}.Text(raw, expected, scope, selection, revision, now)
}

// CoverageTriageText renders an expanded v2 page. Its historical coverage
// counts remain visible even when no events match the L4/L7 filter.
func CoverageTriageText(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time, limited bool) (string, error) {
	return TriageFilter{limited: limited}.CoverageText(raw, expected, scope, selection, revision, now)
}

// Text renders filtered receipts under a v1 grant.
func (f TriageFilter) Text(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time) (string, error) {
	return f.text(raw, expected, scope, selection, revision, now, triageSchemaV1)
}

// CoverageText requires a v2 grant and retains the full fleet source counts.
func (f TriageFilter) CoverageText(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time) (string, error) {
	return f.text(raw, expected, scope, selection, revision, now, triageSchemaV2)
}

func (f TriageFilter) text(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time, schema string) (string, error) {
	var v TriageView
	if err := v.replace(raw, expected, scope, selection, revision, now, schema); err != nil {
		return "", err
	}
	p := &v.page
	p.mode = f.mode
	f.mode = showEvents
	if f != (TriageFilter{}) {
		p.options = f
		p.filter("")
	}
	lines := p.header()
	if p.mode == showTimeline {
		lines = p.timelineLines(lines, 120, 0)
	} else if p.mode != showEvents {
		lines = p.summaryLines(lines)
	}
	var out strings.Builder
	for _, line := range lines {
		out.WriteString(line + "\n")
	}
	if p.mode != showEvents {
		return out.String(), nil
	}
	if len(p.visible) == 0 {
		out.WriteString("No matching events on this page.\n")
	}
	for i, g := range p.visible {
		e := g.events[0]
		fmt.Fprintf(&out, "Group %d | %s | %s | Events %d | Stale %d\n%s\n", i+1, e.Layer, e.Severity, len(g.events), g.stale, g.receiptRange())
		for j, event := range g.events {
			fmt.Fprintf(&out, "  Event %d | %s | %s\n", j+1, event.ReceivedAt, event.Receipt)
		}
	}
	return out.String(), nil
}
