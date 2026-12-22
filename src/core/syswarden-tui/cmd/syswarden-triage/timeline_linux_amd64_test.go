package main

import (
	"strings"
	"testing"
)

func TestTriageTimelineGrant(t *testing.T) {
	for _, coverage := range []bool{false, true} {
		data, g := sample(t)
		args := []string{"--trusted-fd=3"}
		if coverage {
			data, g = coverageSample(t)
			args = append(args, "--coverage")
		}
		args = append(args, "--timeline", "--window=5m", "--severity=high", "--layer=L4", "--stale-only")
		v, out := pageDelivery(t, data, g)
		if !v.run(args, out) {
			t.Fatal("timeline refused")
		}
		text := strings.Join(strings.Fields(output(t, out)), " ")
		if !strings.HasSuffix(text, "1 2025-12-31T23:59:02Z stale 1 1 L4 high") ||
			!strings.Contains(text, "Gaps 1 | L4 only") || !strings.Contains(text, "Current enforcement unknown") ||
			!strings.Contains(text, "Events 1/4 | Groups 1/3") || strings.Contains(text, "Reporting 1/2") != coverage ||
			strings.Contains(text, "2026-01-01T00:00:01Z") || strings.Contains(text, g.Scope) || strings.Contains(text, g.Selection) {
			t.Fatal("timeline exposed hidden receipts or dropped scope")
		}
		testNoUnauthorizedOutput(t, data, g, args, 1767225603, 1767225642)
	}
}

func TestTriageTimelineConflicts(t *testing.T) {
	cases := [][]string{{"--timeline=true"}, {"--timeline", "--timeline"}}
	for _, option := range []string{"--summary", "--severity-gaps", "--explain-filters", "--integrity"} {
		cases = append(cases, []string{"--timeline", option}, []string{option, "--timeline"})
	}
	for _, args := range cases {
		v, out := delivery(t)
		if v.run(append([]string{"--trusted-fd=3"}, args...), out) || output(t, out) != "" {
			t.Fatal("conflicting argument widened the review", args)
		}
	}
}
