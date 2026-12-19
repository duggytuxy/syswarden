package main

import (
	"strings"
	"testing"
)

func TestTriageCombinedFilters(t *testing.T) {
	for _, coverage := range []bool{false, true} {
		args := []string{"--trusted-fd=3"}
		data, g := sample(t)
		if coverage {
			args = append(args, "--coverage")
			data, g = coverageSample(t)
		}
		args = append(args, "--stale-only", "--severity=high", "--window=5m", "--l4-l7")
		v, out := pageDelivery(t, data, g)
		if !v.run(args, out) {
			t.Fatal("review refused")
		}
		text := output(t, out)
		if strings.Contains(text, "2026-01-01T00:00:01Z") || !strings.Contains(text, "Events 1/4 | Groups 1/3") ||
			!strings.Contains(text, "Event 1 | 2025-12-31T23:59:02Z | stale") || strings.Contains(text, "Reporting 1/2") != coverage ||
			strings.Contains(text, g.Scope) || strings.Contains(text, g.Selection) {
			t.Fatal("unexpected review")
		}
		testNoUnauthorizedOutput(t, data, g, args, 1767225603, 1767225642)
	}
}

func TestTriageMalformedFiltersHaveNoOutput(t *testing.T) {
	data, g := coverageSample(t)
	for _, bad := range [][]string{
		{"--severity="}, {"--severity=partial/high"}, {"--severity=HIGH"}, {"--severity=high", "--severity=low"},
		{"--window=0"}, {"--window=60s"}, {"--window=5m", "--window=5m"}, {"--window=1m "}, {"--l4-l7", "--l4-l7"},
		{"--stale-only=1"}, {"--stale-only", "--stale-only"}, {"--stale-only", "--integrity"}, {"--window=1m", "--coverage"},
		{"--stale-only", "--l4-l7", "--severity=high", "--window=1m", "--stale-only"},
	} {
		v, out := pageDelivery(t, data, g)
		if v.run(append([]string{"--trusted-fd=3", "--coverage"}, bad...), out) || output(t, out) != "" {
			t.Fatal("invalid filter accepted", bad)
		}
	}
}
