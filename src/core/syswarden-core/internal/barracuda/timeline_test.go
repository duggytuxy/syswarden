package barracuda

import (
	"slices"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func TestBarracudaDenialOrderAcrossExports(t *testing.T) {
	const a, b, c = "192.0.2.1", "2001:db8::2", "192.0.2.3"
	row := func(id, client, at string) string {
		return strings.NewReplacer("row-1", id, "192.0.2.1", client, "14:00:00.001 +0100", at).Replace(sample)
	}
	first := []string{sample, row("base", a, "13:00:00.500 Z"), row("skew", b, "13:00:01.001 Z"),
		strings.Replace(row("info", c, "13:00:00.500 Z"), "DENY|Locked", "LOG|None", 1)}
	next := []string{sample, row("late", a, "13:00:00.499 Z"), row("tied", a, "14:00:00.500 +01:00"),
		row("after", a, "13:00:00.500000001 Z"), row("again", a, "13:00:02.000 Z"),
		row("future", a, "13:00:02.001 Z"), row("skew2", b, "13:00:01.002 Z"), row("new", c, "13:00:01.001 Z"),
		strings.Replace(row("log", a, "13:00:01.001 Z"), "DENY|Locked", "LOG|None", 1)}
	next = append(next, next[3])
	want := v5.BarracudaTimeline{Schema: v5.BarracudaTimelineSchema, FirstDenials: 3, NewDenials: 7, NoBaseline: 1, Earlier: 1, Equal: 1, Later: 2, Unordered: 2, LaterClients: 1}
	check := func(f, n []string, want v5.BarracudaTimeline) {
		t.Helper()
		p, err := ReadPair(strings.NewReader(pairJSON(t, strings.Join(f, ""), strings.Join(n, ""))))
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.Timeline()
		if err != nil || got != want || got.NewDenials != p.Comparison().NewDenials {
			t.Fatal(got, err)
		}
	}
	for i := range 4 {
		check(first, next, want)
		if i%2 == 0 {
			slices.Reverse(first)
		} else {
			slices.Reverse(next)
		}
	}
	check(first, first, v5.BarracudaTimeline{Schema: v5.BarracudaTimelineSchema, FirstDenials: 3})
	check([]string{sample, row("base6", b, "13:00:00.500 Z")},
		[]string{row("ip6", b, "13:00:01.100 Z"), row("ip4", a, "13:00:01.002 Z")},
		v5.BarracudaTimeline{Schema: v5.BarracudaTimelineSchema, FirstDenials: 2, NewDenials: 2, Later: 2, LaterClients: 2})
	if _, err := (Pair{}).Timeline(); err == nil {
		t.Fatal("empty pair")
	}
}
