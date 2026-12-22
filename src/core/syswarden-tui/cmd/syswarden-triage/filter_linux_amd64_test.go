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
		{"--explain-filters=true"}, {"--explain-filters", "--explain-filters"}, {"--integrity", "--explain-filters"},
		{"--summary", "--explain-filters"}, {"--explain-filters", "--summary"},
		{"--severity-gaps", "--explain-filters"}, {"--explain-filters", "--severity-gaps"},
		{"--layer"}, {"--layer="}, {"--layer=L1"}, {"--layer=L8"}, {"--layer=l4"}, {"--layer=L4/L7"},
		{"--layer=stale/L7"}, {"--layer=L2\x1b[2J"}, {"--layer=L2", "--layer=L4"}, {"--layer=L7", "--layer=L7"},
		{"--l4-l7", "--layer=L4"}, {"--layer=L7", "--l4-l7"}, {"--layer=uncertain", "--integrity"},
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

func TestTriageFilterExplanationGrant(t *testing.T) {
	for _, coverage := range []bool{false, true} {
		args := []string{"--trusted-fd=3"}
		data, g := sample(t)
		if coverage {
			args = append(args, "--coverage")
			data, g = coverageSample(t)
		}
		args = append(args, "--explain-filters", "--l4-l7", "--severity=high", "--stale-only", "--window=1m")
		v, out := pageDelivery(t, data, g)
		if !v.run(args, out) {
			t.Fatal("filter explanation refused")
		}
		text := strings.Join(strings.Fields(output(t, out)), " ")
		if !strings.Contains(text, "Gaps 1 | L4/L7 only") || !strings.Contains(text, "Events 0/4") ||
			!strings.Contains(text, "L2 1 0 1 1 0 0 0") || !strings.Contains(text, "L4 2 0 2 0 0 1 1") ||
			!strings.Contains(text, "L7 1 0 1 0 1 0 0") || strings.Contains(text, "Reporting 1/2") != coverage ||
			strings.Contains(text, "2025-12-31T23:59:02Z") || strings.Contains(text, "partial/critical") || strings.Contains(text, g.Selection) {
			t.Fatal("wrong explanation or private event detail")
		}
		testNoUnauthorizedOutput(t, data, g, args, 1767225603, 1767225642)
	}
}

func TestTriageLayerReportGrant(t *testing.T) {
	for _, coverage := range []bool{false, true} {
		args := []string{"--trusted-fd=3"}
		data, g := sample(t)
		if coverage {
			args = append(args, "--coverage")
			data, g = coverageSample(t)
		}
		args = append(args, "--summary", "--window=5m", "--layer=L4", "--severity=high", "--stale-only")
		v, out := pageDelivery(t, data, g)
		if !v.run(args, out) {
			t.Fatal("layer review refused")
		}
		text := strings.Join(strings.Fields(output(t, out)), " ")
		if !strings.Contains(text, "Gaps 1 | L4 only") || !strings.Contains(text, "L4 1 1 0 1 0 0 0 0") ||
			!strings.Contains(text, "Events 1/4 | Groups 1/3") || strings.Contains(text, "Reporting 1/2") != coverage ||
			strings.Contains(text, "2025-12-31T23:59:02Z") || strings.Contains(text, g.Selection) {
			t.Fatal("incorrect layer summary")
		}
		testNoUnauthorizedOutput(t, data, g, args, 1767225603, 1767225642)
	}
}
