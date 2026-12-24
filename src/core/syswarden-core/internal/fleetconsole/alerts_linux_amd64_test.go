package fleetconsole

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
)

func alertFixture(t *testing.T) ([]byte, AlertAccess, time.Time) {
	t.Helper()
	raw, err := os.ReadFile("../../alertview/testdata/triage-coverage.json")
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.TrimSpace(raw)
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		t.Fatal(err)
	}
	_, _, access := overviewFixture()
	start := time.Unix(frame.At, 0).UTC()
	session := access.Session
	session.IssuedAt, session.AuthenticatedAt = start.Add(-time.Hour), start.Add(-time.Minute)
	session.CheckedAt, session.LastInteraction, session.ExpiresAt = start, start, start.Add(time.Hour)
	grant := AlertGrant{
		Principal: session.Principal, SessionSHA256: session.SessionSHA256, Role: session.Role, Policy: session.Policy,
		ValidFrom: start, ValidUntil: start.Add(time.Minute), Enabled: true,
		ReadTimeline: true, ReadGrouping: true, ReadCoverage: true,
		Page: alertview.TimelinePin{
			SHA256: sha256.Sum256(data), Scope: frame.Scope, Selection: frame.Selection, Revision: frame.Revision, Group: frame.Group,
		},
	}
	return data, AlertAccess{session, grant}, start
}

func TestAlertPanelMatchesTerminal(t *testing.T) {
	data, access, now := alertFixture(t)
	got, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) { return access, now, nil })
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../alertview/testdata/triage-timeline.json")
	var rows []alertReceipt
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 4 {
		t.Fatal("invalid cross-reader fixture", err)
	}
	page := string(got)
	for _, field := range []string{"Stale receipts</dt><dd>1", "Collector gaps</dt><dd>1", "Missing assessments</dt><dd>1",
		"Reporting 1 of 2 peers", "deferred for 1, not requested for 0", "Receipt timeline", "Source coverage", "Supervisor"} {
		if !strings.Contains(page, field) {
			t.Fatal("missing field", field)
		}
	}
	for _, r := range rows {
		_, rest, found := strings.Cut(page, "<time>"+r.ReceivedAt+"</time>")
		record, next, closed := strings.Cut(rest, "</tr>")
		if !found || !closed {
			t.Fatal("missing receipt")
		}
		for _, field := range []string{">" + r.Receipt + "</span>", "Layer</small>" + r.Layer + "</td>", "Severity</small>" + r.Severity + "</td>",
			fmt.Sprintf("Group</small>%d</td>", r.Group), fmt.Sprintf("Event</small>%d</td>", r.Event)} {
			if !strings.Contains(record, field) {
				t.Fatal("wrong receipt", field)
			}
		}
		page = next
	}
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range frame.Events {
		if bytes.Contains(got, []byte(v.EventRef)) || bytes.Contains(got, []byte(v.Bucket)) {
			t.Fatal("private receipt key exposed")
		}
	}
	for _, field := range []string{frame.Scope, frame.Selection, access.Session.Policy.SHA256, "<script", "<form", "https:", "http:", "ZgotmplZ", "Fleet overview"} {
		if bytes.Contains(got, []byte(field)) {
			t.Fatal("unexpected disclosure or external content")
		}
	}
	if raw, err := json.Marshal(access); err != nil || string(raw) != "{}" {
		t.Fatal("access record serialized")
	}
}

func TestAlertPanelRefusesUnboundOrStaleDelivery(t *testing.T) {
	for name, edit := range map[string]func(*AlertAccess, *time.Time, []byte){
		"missing grouping": func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.ReadGrouping = false },
		"missing coverage": func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.ReadCoverage = false },
		"missing timeline": func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.ReadTimeline = false },
		"revoked":          func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Revoked = true },
		"session revoked":  func(a *AlertAccess, _ *time.Time, _ []byte) { a.Session.Revoked = true },
		"principal":        func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Principal.SubjectSHA256[0]++ },
		"session":          func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.SessionSHA256[0]++ },
		"policy":           func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Policy.Ref = "other" },
		"missing policy": func(a *AlertAccess, _ *time.Time, _ []byte) {
			a.Session.Policy = v5.RateReference{}
			a.Grant.Policy = a.Session.Policy
		},
		"approver": func(a *AlertAccess, _ *time.Time, _ []byte) {
			a.Session.Role = "approver"
			a.Grant.Role = a.Session.Role
		},
		"role":        func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Role = "admin" },
		"page":        func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Page.SHA256[0]++ },
		"scope":       func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Page.Scope = a.Grant.Page.Selection },
		"selection":   func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Page.Selection = a.Grant.Page.Scope },
		"revision":    func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Page.Revision++ },
		"group":       func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Page.Group = "internal" },
		"future":      func(a *AlertAccess, now *time.Time, _ []byte) { *now = now.Add(-time.Nanosecond) },
		"page expiry": func(a *AlertAccess, now *time.Time, _ []byte) { *now = now.Add(40 * time.Second) },
		"overlong": func(a *AlertAccess, _ *time.Time, _ []byte) {
			a.Grant.ValidUntil = a.Grant.ValidFrom.Add(91 * time.Second)
		},
		"modified bytes": func(_ *AlertAccess, _ *time.Time, b []byte) { b[0]++ },
	} {
		for _, at := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/%d", name, at), func(t *testing.T) {
				data, access, now := alertFixture(t)
				calls := 0
				out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) {
					calls++
					if calls == at {
						edit(&access, &now, data)
					}
					return access, now, nil
				})
				if err != alertview.ErrUnavailable || out != nil || calls != at {
					t.Fatal("partial output or missed authority boundary", calls, err)
				}
			})
		}
	}
}

func TestAlertPanelLeaseEndpoints(t *testing.T) {
	for _, path := range []string{"grant", "session", "step-up", "equivalent zone", "changed assignment", "rollback"} {
		t.Run(path, func(t *testing.T) {
			data, a, now := alertFixture(t)
			next := now.Add(time.Second)
			switch path {
			case "grant":
				a.Grant.ValidUntil = next
			case "session":
				a.Session.ExpiresAt = next
			case "step-up":
				a.Session.AuthenticatedAt = next.Add(-5 * time.Minute)
			case "rollback":
				now, next = next, now
			}
			calls := 0
			out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) {
				calls++
				if calls == 1 {
					return a, now, nil
				}
				if path == "equivalent zone" {
					a.Grant.ValidFrom = a.Grant.ValidFrom.In(time.FixedZone("clock", 3600))
				}
				if path == "changed assignment" {
					a.Grant.Role = "admin"
					a.Session.Role = "admin"
				}
				return a, next, nil
			})
			if calls != 2 || (path == "equivalent zone") != (err == nil && len(out) > 0) || path != "equivalent zone" && out != nil {
				t.Fatal("wrong lease decision", calls, err)
			}
		})
	}
}

func TestAlertPanelEmptyAndMissing(t *testing.T) {
	data, a, now := alertFixture(t)
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		t.Fatal(err)
	}
	frame.Events = []v5.TriageEvent{}
	frame.Gaps = frame.Peers
	frame.Coverage = v5.TriageCoverage{Missing: frame.Peers}
	data, err = v5.EncodeCoverageTriage(frame)
	if err != nil {
		t.Fatal(err)
	}
	a.Grant.Page.SHA256 = sha256.Sum256(data)
	out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) { return a, now, nil })
	if err != nil || !bytes.Contains(out, []byte("Reporting 0 of 2 peers")) || !bytes.Contains(out, []byte("No receipts on this page.")) {
		t.Fatal("lost missing assessments", err)
	}
}

func TestObservationContextHasSeparatePermission(t *testing.T) {
	data, access, now := alertFixture(t)
	render := func() string {
		t.Helper()
		out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) { return access, now, nil })
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if strings.Contains(render(), `href="#observations"`) {
		t.Fatal("context disclosed on timeline grant")
	}
	access.Grant.ReadContext = true
	html := render()
	for _, field := range []string{`id="observations"`, `href="#observations"`, "Receipt groups</dt><dd>3", "Groups with multiple receipts</dt><dd>1", "Groups with tied endpoints</dt><dd>3", "Groups with arrivals inside</dt><dd>0", "Observation &amp; context", "Receipt timeline", "partial/critical"} {
		if !strings.Contains(html, field) {
			t.Fatal("missing", field)
		}
	}
	if strings.Count(html, "Tied</small><span class=\"scope\">2</span>") != 3 {
		t.Fatal("wrong tie counts")
	}
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{frame.Selection, frame.Scope, frame.Events[0].Bucket, frame.Events[0].EventRef, "<script", "<form", "https:", "http:", "ZgotmplZ"} {
		if strings.Contains(html, field) {
			t.Fatal("context leaked an identifier or external content")
		}
	}
	for _, mutate := range []func(*AlertAccess){
		func(a *AlertAccess) { a.Grant.ReadContext = false },
		func(a *AlertAccess) { a.Grant.ReadGrouping = false },
		func(a *AlertAccess) { a.Grant.ReadTimeline = false },
		func(a *AlertAccess) { a.Grant.ReadCoverage = false },
		func(a *AlertAccess) { a.Grant.Page.Selection = "other" },
		func(a *AlertAccess) { a.Session.Revoked = true },
	} {
		calls := 0
		out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) {
			calls++
			a := access
			if calls == 2 {
				mutate(&a)
			}
			return a, now, nil
		})
		if calls != 2 || err != alertview.ErrUnavailable || out != nil {
			t.Fatal("context leaked on changed grant")
		}
	}
	frame.Events = []v5.TriageEvent{}
	data, err = v5.EncodeCoverageTriage(frame)
	if err != nil {
		t.Fatal(err)
	}
	access.Grant.Page.SHA256 = sha256.Sum256(data)
	empty := render()
	if strings.Count(empty, "No receipts on this page.") != 2 || !strings.Contains(empty, "Receipt groups</dt><dd>0") {
		t.Fatal("empty context")
	}
}

func TestRepeatedGroupHistoryUsesVisibleReceiptOrder(t *testing.T) {
	data, a, now := alertFixture(t)
	render := func() string {
		t.Helper()
		out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) { return a, now, nil })
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if strings.Contains(render(), "<details>") {
		t.Fatal("timeline permission exposed context")
	}
	a.Grant.ReadContext = true
	f, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range []struct {
		at            string
		first, second int
	}{
		{"2026-01-01T00:00:01.000000001Z", 2, 1},
		{"2026-01-01T00:00:01Z", 1, 2},
	} {
		f.Events[3].ReceivedAt = sample.at
		data, err = v5.EncodeCoverageTriage(f)
		if err != nil {
			t.Fatal(err)
		}
		a.Grant.Page.SHA256 = sha256.Sum256(data)
		page := render()
		_, details, ok := strings.Cut(page, "<details>")
		history, _, end := strings.Cut(details, "</details>")
		if !ok || !end || strings.Count(page, "<details>") != 1 || strings.Count(history, "<li>") != 2 ||
			!strings.Contains(history, "Group #1 · L4 · high") || !strings.Contains(history, "2 receipts · 1 stale") || !strings.Contains(history, sample.at) {
			t.Fatal("unexpected repeated group population")
		}
		left := strings.Index(history, fmt.Sprintf("Event %d<", sample.first))
		right := strings.Index(history, fmt.Sprintf("Event %d<", sample.second))
		if left < 0 || left >= right {
			t.Fatal("wrong order within group")
		}
	}
	f.Events = f.Events[:3]
	data, err = v5.EncodeCoverageTriage(f)
	if err != nil {
		t.Fatal(err)
	}
	a.Grant.Page.SHA256 = sha256.Sum256(data)
	if strings.Contains(render(), "Receipts in repeated groups") {
		t.Fatal("singletons exposed a repeated group")
	}
}

func TestAlertPanelFilteredLease(t *testing.T) {
	data, access, now := alertFixture(t)
	grant := &access.Grant
	grant.Filtered, grant.ReadContext = true, true
	grant.Query = alertview.SummaryQuery{Layer: "L4", Severity: "high", Window: 5 * time.Minute}
	render := func() string {
		t.Helper()
		out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) { return access, now, nil })
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	page := render()
	for _, label := range []string{"Layer L4", "Severity high", "Last 5 minutes", "Receipt filters"} {
		if strings.Count(page, label) != 2 {
			t.Fatal("filter missing on one tab", label)
		}
	}
	for _, field := range []string{"Reporting 1 of 2 peers", "Collector gaps</dt><dd>1", "2 distinct times", "Peak of 1 per timestamp", "Receipts</dt><dd>2"} {
		if !strings.Contains(page, field) {
			t.Fatal("missing selection information", field)
		}
	}
	if strings.Contains(page, "partial/critical") || strings.Contains(page, "Layer</small>L2") {
		t.Fatal("excluded layer exposed")
	}
	grant.Query.StaleOnly = true
	page = render()
	if strings.Contains(page, "<details>") || strings.Contains(page, "<time>2026-01-01T00:00:01Z</time>") || !strings.Contains(page, "2025-12-31T23:59:02Z") || !strings.Contains(page, "Stale receipts only") {
		t.Fatal("hidden receipt changed history")
	}
	grant.Query.Layer = "L3"
	page = render()
	if strings.Count(page, "No matching receipts") != 2 || strings.Contains(page, "2025-12-31T23:59:02Z") {
		t.Fatal("empty selection revealed receipts")
	}
	grant.ReadContext = false
	if page = render(); strings.Contains(page, "observations-title") || strings.Count(page, "Receipt filters") != 1 {
		t.Fatal("timeline grant exposed context")
	}
	for _, change := range []func(*AlertGrant){
		func(g *AlertGrant) { g.Query = alertview.SummaryQuery{} },
		func(g *AlertGrant) { g.Filtered = false },
		func(g *AlertGrant) { g.Query.Layer = "invalid" },
		func(g *AlertGrant) { g.Query.SeverityGaps = true },
		func(g *AlertGrant) { g.Query.Window = time.Second },
	} {
		out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) { a := access; change(&a.Grant); return a, now, nil })
		if err != alertview.ErrUnavailable || out != nil {
			t.Fatal("partial or invalid filter relaxed access")
		}
	}
	for _, context := range []bool{false, true} {
		grant.ReadContext = context
		calls := 0
		out, err := RenderAlerts(data, func() (AlertAccess, time.Time, error) {
			calls++
			a := access
			if calls == 2 {
				a.Grant.Query.Layer = "L4"
			}
			return a, now, nil
		})
		if calls != 2 || err != alertview.ErrUnavailable || out != nil {
			t.Fatal("released bytes after scope changed")
		}
	}
}

func TestAlertSummaryDoesNotReleaseRows(t *testing.T) {
	data, a, now := alertFixture(t)
	current := func() (AlertAccess, time.Time, error) { return a, now, nil }
	if out, err := RenderAlertSummary(data, current); err != alertview.ErrUnavailable || out != nil {
		t.Fatal("timeline permission exposed aggregate")
	}
	a.Grant.ReadSummary = true
	a.Grant.ReadTimeline, a.Grant.ReadGrouping = false, false
	if out, err := RenderAlerts(data, current); err != alertview.ErrUnavailable || out != nil {
		t.Fatal("summary permission exposed timeline")
	}
	f, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		t.Fatal(err)
	}
	render := func() string {
		t.Helper()
		out, err := RenderAlertSummary(data, current)
		if err != nil {
			t.Fatal(err)
		}
		html := string(out)
		for _, hidden := range []string{"<details>", "Receipt timeline", "partial/critical", `id="observations-link"`, `id="observations"`, `href="#observations"`, "ZgotmplZ", f.Scope, f.Selection} {
			if strings.Contains(html, hidden) {
				t.Fatal("private detail or unsafe value in summary")
			}
		}
		for _, event := range f.Events {
			for _, value := range []string{event.EventRef, event.Bucket, event.ReceivedAt} {
				if strings.Contains(html, value) {
					t.Fatal("event value in summary")
				}
			}
		}
		if strings.Count(html, `class="layer-count"`) != 7 || !strings.Contains(html, "Reporting 1 of 2 peers") || !strings.Contains(html, "Collector gaps</dt><dd>1") {
			t.Fatal("incomplete aggregate")
		}
		return html
	}
	page := render()
	if !strings.Contains(page, "Receipts</dt><dd>4") || !strings.Contains(page, "Stale receipts</dt><dd>1") || strings.Count(page, `viewBox="0 0 4 1"`) != 7 || !strings.Contains(page, `<rect width="2" height="1"/>`) {
		t.Fatal("wrong totals or chart")
	}
	a.Grant.ReadTimeline, a.Grant.ReadGrouping, a.Grant.ReadContext = true, true, true
	if render() != page {
		t.Fatal("additional rights widened the requested document")
	}
	a.Grant.Filtered = true
	a.Grant.Query = alertview.SummaryQuery{Layer: "L4", StaleOnly: true}
	page = render()
	if !strings.Contains(page, "Layer L4") || !strings.Contains(page, "Stale receipts only") || !strings.Contains(page, "Receipts</dt><dd>1") || strings.Count(page, `viewBox="0 0 1 1"`) != 7 {
		t.Fatal("hidden rows affected selection")
	}
	a.Grant.Query.Layer = "L3"
	page = render()
	if !strings.Contains(page, "No matching receipts.") || strings.Contains(page, `preserveAspectRatio="none"`) || !strings.Contains(page, "Receipts</dt><dd>0") {
		t.Fatal("empty selection has a denominator")
	}
	for _, mutate := range []func(*AlertAccess, *time.Time, []byte){
		func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.ReadSummary = false },
		func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.ReadCoverage = false },
		func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Revoked = true },
		func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Query = alertview.SummaryQuery{} },
		func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Query.SeverityGaps = true },
		func(a *AlertAccess, _ *time.Time, _ []byte) { a.Grant.Page.SHA256[0]++ },
		func(_ *AlertAccess, clock *time.Time, _ []byte) { *clock = time.Unix(f.Until, 0) },
		func(_ *AlertAccess, _ *time.Time, data []byte) { data[0]++ },
	} {
		for _, at := range []int{1, 2} {
			raw, calls := bytes.Clone(data), 0
			out, err := RenderAlertSummary(raw, func() (AlertAccess, time.Time, error) {
				calls++
				copyAccess, clock := a, now
				if calls == at {
					mutate(&copyAccess, &clock, raw)
				}
				return copyAccess, clock, nil
			})
			if calls != at || err != alertview.ErrUnavailable || out != nil {
				t.Fatal("released bytes on denied summary", at, calls, err)
			}
		}
	}
}

func TestAlertAgeDistributionRequiresSeparateGrant(t *testing.T) {
	data, a, now := alertFixture(t)
	current := func() (AlertAccess, time.Time, error) { return a, now, nil }
	a.Grant.ReadSummary = true
	a.Grant.ReadTimeline, a.Grant.ReadGrouping = false, false
	render := func() string {
		t.Helper()
		out, err := RenderAlertSummary(data, current)
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		for _, hidden := range []string{"<details>", "ZgotmplZ", "2025-12-31T23:59:02Z", "2026-01-01T00:00:01Z", a.Grant.Page.Scope, a.Grant.Page.Selection} {
			if strings.Contains(s, hidden) {
				t.Fatal("unexpected disclosure")
			}
		}
		return s
	}
	if strings.Contains(render(), `id="ages-title"`) {
		t.Fatal("unapproved age bands")
	}
	a.Grant.ReadAges = true
	s := render()
	if strings.Count(s, "stroke-dasharray=") != 2 || !strings.Contains(s, `class="age-0" pathLength="4" stroke-dasharray="3 1" stroke-dashoffset="-0"`) || !strings.Contains(s, `class="age-1" pathLength="4" stroke-dasharray="1 3" stroke-dashoffset="-3"`) {
		t.Fatal("wrong age arcs")
	}
	if _, err := RenderAlerts(data, current); err != alertview.ErrUnavailable {
		t.Fatal("age grant exposed timeline")
	}
	a.Grant.Filtered = true
	a.Grant.Query = alertview.SummaryQuery{Layer: "L4", StaleOnly: true}
	s = render()
	if strings.Count(s, "stroke-dasharray=") != 1 || !strings.Contains(s, `class="age-1" pathLength="1" stroke-dasharray="1 0"`) || !strings.Contains(s, "Reporting 1 of 2 peers") {
		t.Fatal("wrong filter")
	}
	a.Grant.Query.Window = time.Minute
	if s = render(); strings.Contains(s, "stroke-dasharray=") || !strings.Contains(s, "No matching receipts to distribute by age.") {
		t.Fatal("empty age chart")
	}
	for _, final := range []func(*AlertAccess, *time.Time){
		func(g *AlertAccess, _ *time.Time) { g.Grant.ReadAges = false },
		func(g *AlertAccess, _ *time.Time) { g.Grant.Query.Window = time.Hour },
		func(g *AlertAccess, _ *time.Time) { g.Grant.Page.Revision++ },
		func(g *AlertAccess, n *time.Time) { *n = g.Grant.ValidUntil },
	} {
		calls := 0
		out, err := RenderAlertSummary(data, func() (AlertAccess, time.Time, error) {
			v, n := a, now
			calls++
			if calls == 2 {
				final(&v, &n)
			}
			return v, n, nil
		})
		if calls != 2 || err != alertview.ErrUnavailable || out != nil {
			t.Fatal("delivered after grant change")
		}
	}
}
