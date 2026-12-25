package fleetconsole

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"syswarden-core/alertview"
)

func TestSummaryRequiresSeparateSeverityDisclosure(t *testing.T) {
	data, a, now := alertFixture(t)
	g := &a.Grant
	g.ReadTimeline, g.ReadGrouping, g.ReadSummary = false, false, true
	const title = "Why severity is uncertain"
	current := func() (AlertAccess, time.Time, error) { return a, now, nil }
	view := func() string {
		t.Helper()
		out, err := RenderAlertSummary(data, current)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if strings.Contains(view(), title) {
		t.Fatal("ungranted breakdown")
	}
	g.ReadSeverityGaps = true
	section := func() string {
		t.Helper()
		page := view()
		_, tail, ok := strings.Cut(page, title)
		part, _, closed := strings.Cut(tail, "</section>")
		if !ok || !closed || strings.Contains(page, "partial/critical") || strings.Contains(page, "Receipt timeline") || strings.Contains(page, g.Page.Selection) {
			t.Fatal("invalid disclosure")
		}
		return part
	}
	if s := section(); strings.Count(s, `<th scope="row">`) != 2 || !strings.Contains(s, "Unavailable</small>1") || !strings.Contains(s, "Partial</small>1") || strings.Contains(view(), "Receipt age at snapshot") {
		t.Fatal("invalid full counts")
	}
	g.Filtered = true
	g.Query = alertview.SummaryQuery{Layer: "L7"}
	g.ReadAges = true
	if s := section(); strings.Contains(s, ">L2<") || !strings.Contains(s, ">L7<") || strings.Contains(s, "Unavailable</small>1") || !strings.Contains(view(), "Receipt age at snapshot") {
		t.Fatal("other population in summary")
	}
	g.Query.Layer = "L4"
	if !strings.Contains(section(), "No uncertain severity ratings") {
		t.Fatal("stale receipt became uncertain rating")
	}
	for _, when := range []int{1, 2} {
		for _, change := range []func(*AlertGrant){
			func(b *AlertGrant) { b.ReadSummary = false },
			func(b *AlertGrant) { b.Revoked = true },
			func(b *AlertGrant) { b.Query.SeverityGaps = true },
			func(b *AlertGrant) { b.Page.SHA256[0] ^= 1 },
			func(b *AlertGrant) { b.Filtered = false },
		} {
			calls := 0
			raw, err := RenderAlertSummary(data, func() (AlertAccess, time.Time, error) {
				b := a
				calls++
				if calls == when {
					change(&b.Grant)
				}
				return b, now, nil
			})
			if err != alertview.ErrUnavailable || raw != nil || calls != when {
				t.Fatal("invalid grant released a page")
			}
		}
	}
	calls := 0
	raw, err := RenderAlertSummary(bytes.Clone(data), func() (AlertAccess, time.Time, error) {
		calls++
		b := a
		if calls == 2 {
			b.Grant.ReadSeverityGaps = false
		}
		return b, now, nil
	})
	if err != alertview.ErrUnavailable || raw != nil || calls != 2 {
		t.Fatal("revocation released a page")
	}
}
