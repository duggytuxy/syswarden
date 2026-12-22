package fleetconsole

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestFleetRatePageRefusesUnboundInput(t *testing.T) {
	out, err := RenderRates(v5.FleetStateView{}, time.Time{}, nil, v5.FleetRateGrant{}, Access{})
	if err != v5.ErrFleetRatePanel || out != nil {
		t.Fatal("invalid grant disclosed content")
	}
}

func TestFleetRatePageOffline(t *testing.T) {
	rate := v5.FleetRateCard{
		Eligible: "6", Matched: "4", OtherCount: "0", UnknownCount: "1", StaleCount: "1", Minimum: "1", Excluded: "0",
		Rate: v5.Field{State: v5.Partial, Value: "66.67"}, Other: v5.Field{State: v5.Partial, Value: "0.00"},
		Unknown: v5.Field{State: v5.Partial, Value: "16.67"}, Stale: v5.Field{State: v5.Partial, Value: "16.67"},
	}
	empty := v5.FleetRateCard{Eligible: "0", Minimum: "1", Excluded: "6", Rate: v5.Field{State: v5.Unavailable}}
	p := v5.FleetRatePanel{Group: "internal", Reporting: rate, Protection: rate, Conformity: empty,
		MeasuredAt: "2026-10-17T10:00:00Z", ReadAt: "2026-10-17T10:00:02Z"}
	out, err := render(p, "Read-only")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	_, styles, ok := strings.Cut(s, "<style>")
	css, _, closed := strings.Cut(styles, "</style>")
	sum := sha256.Sum256([]byte(css))
	if !ok || !closed || !strings.Contains(s, "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Fatal("stylesheet does not match the offline policy")
	}
	for text, want := range map[string]int{"<article>": 3, "66.67": 2, "16.67%": 4, "Not available": 1, "0 of 0": 0,
		"Internal": 1, "default-src 'none'": 1, "<script": 0, "http:": 0, "https:": 0, "@import": 0, "src=": 0,
		"href=": 3, "href=\"#overview\"": 1, "href=\"#identity\"": 1, "href=\"#roles\"": 1,
		"id=\"compact\"": 1, "aria-label=\"Icon-only navigation\"": 1, "class=\"ring\"": 2, "pathLength=\"6\"": 6,
		"<form": 0, "type=\"password\"": 0, "type=\"checkbox\"": 1, "stroke-dasharray=\"4 2\"": 2,
		p.MeasuredAt: 1, p.ReadAt: 1, "ZgotmplZ": 0} {
		if strings.Count(s, text) != want {
			t.Errorf("wrong occurrences of %q", text)
		}
	}
	p.MeasuredAt = "<script>private</script>"
	out, err = render(p, "Read-only")
	if err != nil || strings.Contains(string(out), p.MeasuredAt) {
		t.Fatal("unescaped text")
	}
	p.Protection.OtherCount = "1"
	if out, err := render(p, "Read-only"); err == nil || out != nil {
		t.Fatal("inconsistent sectors returned a partial page")
	}
	p.Protection = rate
	p.Group = "unbound"
	if out, err := render(p, "Read-only"); err == nil || out != nil {
		t.Fatal("unknown group shown")
	}
}
