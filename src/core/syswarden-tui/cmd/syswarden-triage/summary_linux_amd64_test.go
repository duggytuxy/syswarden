//go:build linux && amd64

package main

import (
	"strings"
	"testing"
)

func TestTriageSummaryGrant(t *testing.T) {
	for _, coverage := range []bool{false, true} {
		data, g := sample(t)
		args := []string{"--trusted-fd=3"}
		if coverage {
			data, g = coverageSample(t)
			args = append(args, "--coverage")
		}
		args = append(args, "--summary", "--window=5m", "--severity=high", "--stale-only", "--l4-l7")
		v, out := pageDelivery(t, data, g)
		if !v.run(args, out) {
			t.Fatal("refused filtered summary")
		}
		text := output(t, out)
		if strings.Contains(text, "Event 1") || strings.Contains(text, g.Selection) || !strings.Contains(strings.Join(strings.Fields(text), " "), "L4 1 1 0 1 0 0 0 0") || strings.Contains(text, "Reporting 1/2") != coverage {
			t.Fatal("wrong disclosure")
		}
		testNoUnauthorizedOutput(t, data, g, args, 1767225603, 1767225642)
	}
	for _, args := range [][]string{{"--summary", "--summary"}, {"--summary=true"}, {"--integrity", "--summary"}} {
		data, g := sample(t)
		v, out := pageDelivery(t, data, g)
		if v.run(append([]string{"--trusted-fd=3"}, args...), out) || output(t, out) != "" {
			t.Fatal("invalid summary arguments")
		}
	}
}

func TestTriageSeverityGapGrant(t *testing.T) {
	for _, coverage := range []bool{false, true} {
		data, g := sample(t)
		args := []string{"--trusted-fd=3"}
		if coverage {
			data, g = coverageSample(t)
			args = append(args, "--coverage")
		}
		args = append(args, "--severity-gaps", "--window=5m", "--severity=uncertain", "--l4-l7")
		v, out := pageDelivery(t, data, g)
		if !v.run(args, out) {
			t.Fatal("refused severity gaps")
		}
		text := strings.Join(strings.Fields(output(t, out)), " ")
		if !strings.Contains(text, "L7 1 1 0 0 0 0 0") || !strings.Contains(text, "L2 0 0 0 0 0 0 0") ||
			strings.Contains(text, "Reporting 1/2") != coverage || strings.Contains(text, "partial/critical") ||
			strings.Contains(text, "Event 1") || strings.Contains(text, g.Selection) {
			t.Fatal("wrong gap disclosure")
		}
		testNoUnauthorizedOutput(t, data, g, args, 1767225603, 1767225642)
	}
	for _, args := range [][]string{
		{"--severity-gaps", "--severity-gaps"}, {"--severity-gaps=true"}, {"--integrity", "--severity-gaps"},
		{"--summary", "--severity-gaps"}, {"--severity-gaps", "--summary"},
	} {
		v, out := delivery(t)
		if v.run(append([]string{"--trusted-fd=3"}, args...), out) || output(t, out) != "" {
			t.Fatal("invalid severity gap arguments")
		}
	}
}
