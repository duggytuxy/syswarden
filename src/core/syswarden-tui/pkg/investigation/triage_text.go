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
	var v TriageView
	if err := v.Replace(raw, expected, scope, selection, revision, now); err != nil {
		return "", err
	}
	if limited {
		v.Key("t", now)
	}
	p := &v.page
	var out strings.Builder
	for _, line := range p.header() {
		out.WriteString(line + "\n")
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
