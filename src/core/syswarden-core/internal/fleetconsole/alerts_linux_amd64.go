package fleetconsole

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
)

// AlertGrant separates permission to read counts from permission to read
// individual receipts. A rate grant cannot be used here. Any change
// to the selection, collector or upstream authority must revoke the grant.
// Filtered requires a specific, nonempty query. Reject a query without
// this flag too, so a partially populated grant cannot expand access.
type AlertGrant struct {
	ReadSummary, ReadAges, ReadSeverityGaps                 bool                   `json:"-"`
	Filtered                                                bool                   `json:"-"`
	Query                                                   alertview.SummaryQuery `json:"-"`
	Principal                                               Principal              `json:"-"`
	SessionSHA256                                           [sha256.Size]byte      `json:"-"`
	Role                                                    string                 `json:"-"`
	Policy                                                  v5.RateReference       `json:"-"`
	Page                                                    alertview.TimelinePin  `json:"-"`
	ValidFrom, ValidUntil                                   time.Time              `json:"-"`
	Enabled, Revoked, AllowPasswordTOTP, RequireDeviceBound bool                   `json:"-"`
	ReadTimeline, ReadGrouping, ReadCoverage, ReadContext   bool                   `json:"-"`
}

// AlertAccess comes from two independent server-side decisions. Never
// accept either decision or the assessment clock from a browser.
type AlertAccess struct {
	Session SessionEvidence `json:"-"`
	Grant   AlertGrant      `json:"-"`
}

func (a AlertAccess) utc() AlertAccess {
	a.Session = a.Session.utc()
	a.Grant.ValidFrom, a.Grant.ValidUntil = a.Grant.ValidFrom.UTC(), a.Grant.ValidUntil.UTC()
	return a
}

func (a AlertAccess) authorize(now time.Time, summaryOnly bool) (string, bool) {
	g := a.Grant
	if summaryOnly {
		if !g.ReadSummary {
			return "", false
		}
	} else if !g.ReadTimeline || !g.ReadGrouping {
		return "", false
	}
	if g.Filtered != (g.Query != (alertview.SummaryQuery{})) ||
		!g.Enabled || g.Revoked || !g.ReadCoverage ||
		!g.Policy.WellFormed() || strings.Trim(g.Policy.SHA256, "0") == "" || a.Session.Policy != g.Policy ||
		g.ValidFrom.IsZero() || now.Before(g.ValidFrom.UTC()) || !now.Before(g.ValidUntil.UTC()) ||
		g.ValidUntil.UTC().Sub(g.ValidFrom.UTC()) > v5.TriageSeconds*time.Second {
		return "", false
	}
	return a.Session.readRole(now, g.Principal, g.SessionSHA256, g.Role, g.AllowPasswordTOTP, g.RequireDeviceBound)
}

type receiptHistory struct {
	v5.ReceiptWindow
	Rows []alertReceipt
}

type alertContext struct {
	History                         []receiptHistory
	Windows                         []v5.ReceiptWindow
	Repeated, WithOverlap, WithTies int
}

type ageSlice struct {
	Label                     string
	Count, Stale, Gap, Offset int
}

type severityGapRow struct {
	Layer string
	alertview.SeverityGapCounts
}

type alertPanel struct {
	SeverityGaps                                                   []severityGapRow
	ExplainSeverity                                                bool
	Ages                                                           []ageSlice
	Summary                                                        []alertview.LayerSummary
	Total                                                          int
	Filters                                                        []string
	Context                                                        *alertContext
	Peers, Gaps, Stale, Missing, Reporting, Deferred, NotRequested int
	Rows                                                           []alertReceipt
	Sources                                                        []alertSource
}

type alertReceipt struct {
	Group, Event                         int
	ReceivedAt, Receipt, Layer, Severity string
}

type alertSource struct {
	Name string
	v5.SourceCounts
}

func newAlertPanel(peers, gaps int, c v5.TriageCoverage, q alertview.SummaryQuery) *alertPanel {
	p := &alertPanel{
		Peers: peers, Gaps: gaps, Missing: c.Missing,
		Reporting: peers - c.Missing, Deferred: c.Deferred, NotRequested: c.NotRequested,
		Sources: []alertSource{
			{"Logs", c.Logs}, {"Audit", c.Audit}, {"File notifications", c.Notifications},
			{"Reconciliation", c.Reconciliation}, {"Filtering", c.Filtering},
		},
	}
	if q.Layer != "" {
		p.Filters = append(p.Filters, "Layer "+q.Layer)
	}
	if q.Severity != "" {
		p.Filters = append(p.Filters, "Severity "+q.Severity)
	}
	if q.Window != 0 {
		window := map[time.Duration]string{time.Minute: "1 minute", 5 * time.Minute: "5 minutes", time.Hour: "1 hour", 24 * time.Hour: "24 hours"}
		p.Filters = append(p.Filters, "Last "+window[q.Window])
	}
	if q.StaleOnly {
		p.Filters = append(p.Filters, "Stale receipts only")
	}
	return p
}

func timelinePanel(t alertview.ReceiptTimeline) *alertPanel {
	p := newAlertPanel(t.Peers, t.Gaps, t.Coverage, t.Query)
	p.Total = len(t.Rows)
	p.Rows = make([]alertReceipt, 0, p.Total)
	for _, r := range t.Rows {
		if r.Receipt == v5.Stale {
			p.Stale++
		}
		p.Rows = append(p.Rows, alertReceipt{r.Group, r.Event, r.ReceivedAt.UTC().Format(time.RFC3339Nano), r.Receipt, r.Layer, r.Severity})
	}
	return p
}

// RenderAlerts produces a single private, historical document. Resolve
// the same lease again after rendering and before releasing any bytes.
// Keep the original data stable throughout the call. Enforce expiry and
// revocation separately at delivery. Never cache or publish the output.
func RenderAlerts(data []byte, current func() (AlertAccess, time.Time, error)) ([]byte, error) {
	return renderAlertPage(data, current, false)
}

// RenderAlertSummary returns only authorized layer totals and page-level
// coverage. Even a viewer with additional grants receives no timeline,
// grouping or context in this document. Enforce expiry at delivery.
func RenderAlertSummary(data []byte, current func() (AlertAccess, time.Time, error)) ([]byte, error) {
	return renderAlertPage(data, current, true)
}

func renderAlertPage(data []byte, current func() (AlertAccess, time.Time, error), summaryOnly bool) ([]byte, error) {
	if current == nil || len(data) == 0 || len(data) > v5.MaxTriageBytes {
		return nil, alertview.ErrUnavailable
	}
	page := bytes.Clone(data)
	first, start, err := current()
	if err != nil || !bytes.Equal(data, page) {
		return nil, alertview.ErrUnavailable
	}
	start = start.UTC()
	role, ok := first.authorize(start, summaryOnly)
	if !ok {
		return nil, alertview.ErrUnavailable
	}
	var view panelData
	var until int64
	if summaryOnly {
		view, until, err = summaryView(page, first.Grant, start)
	} else {
		view, until, err = timelineView(page, first.Grant, start)
	}
	if err != nil || view.Group == "" {
		return nil, alertview.ErrUnavailable
	}
	view.Role, view.ReadAt = role, start.Format(time.RFC3339Nano)
	var out bytes.Buffer
	if ratesPage.Execute(&out, view) != nil {
		return nil, alertview.ErrUnavailable
	}
	last, end, err := current()
	end = end.UTC()
	if err != nil || last.utc() != first.utc() || end.Before(start) || end.Unix() >= until || !bytes.Equal(data, page) {
		return nil, alertview.ErrUnavailable
	}
	if _, ok := last.authorize(end, summaryOnly); !ok {
		return nil, alertview.ErrUnavailable
	}
	return out.Bytes(), nil
}

func summaryView(page []byte, g AlertGrant, start time.Time) (panelData, int64, error) {
	var counts alertview.CoverageSummary
	var ages v5.ReceiptAges
	var err error
	var details alertview.SeverityGapSummary
	if g.ReadSeverityGaps {
		details, ages, err = alertview.ReadPinnedSeverityGaps(page, g.Page, start, g.Filtered, g.Query, g.ReadAges)
		counts = details.CoverageSummary
	} else if g.ReadAges {
		var result alertview.AgeSummary
		result, err = alertview.ReadPinnedAgeSummary(page, g.Page, start, g.Filtered, g.Query)
		counts, ages = result.CoverageSummary, result.Ages
	} else if g.Filtered {
		var filtered alertview.FilteredSummary
		filtered, err = alertview.ReadPinnedFilteredSummary(page, g.Page, start, g.Query)
		counts = filtered.CoverageSummary
	} else {
		counts, err = alertview.ReadPinnedSummary(page, g.Page, start)
	}
	if err != nil {
		return panelData{}, 0, alertview.ErrUnavailable
	}
	panel := newAlertPanel(counts.Peers, counts.Gaps, counts.Coverage, g.Query)
	panel.Summary = counts.Rows[:]
	panel.ExplainSeverity = g.ReadSeverityGaps
	for i, row := range panel.Summary {
		if g.ReadSeverityGaps && row.Uncertain > 0 {
			gap := details.SeverityGaps[i]
			if gap.Partial+gap.Stale+gap.Missing+gap.Unavailable+gap.Rejected+gap.NotApplicable != row.Uncertain {
				return panelData{}, 0, alertview.ErrUnavailable
			}
			panel.SeverityGaps = append(panel.SeverityGaps, severityGapRow{row.Layer, gap})
		}
		panel.Total += row.Events
		panel.Stale += row.Stale
	}
	if g.ReadAges {
		offset, stale := 0, 0
		for i, label := range [...]string{"Under 1 min", "1 to <5 min", "5 to <60 min", "1 to <24 h", "24 h or more"} {
			row := ages[i]
			panel.Ages = append(panel.Ages, ageSlice{label, row.Receipts, row.Stale, panel.Total - row.Receipts, offset})
			offset += row.Receipts
			stale += row.Stale
		}
		if offset != panel.Total || stale != panel.Stale {
			return panelData{}, 0, alertview.ErrUnavailable
		}
	}
	return panelData{Group: groupName(counts.Group), Alerts: panel, MeasuredAt: time.Unix(counts.At, 0).UTC().Format(time.RFC3339)}, counts.Until, nil
}

func timelineView(page []byte, g AlertGrant, start time.Time) (panelData, int64, error) {
	var t alertview.ReceiptTimeline
	var windows []v5.ReceiptWindow
	var err error
	switch {
	case g.Filtered && g.ReadContext:
		t, windows, err = alertview.ReadPinnedFilteredContext(page, g.Page, start, g.Query)
	case g.Filtered:
		t, err = alertview.ReadPinnedFilteredTimeline(page, g.Page, start, g.Query)
	case g.ReadContext:
		t, windows, err = alertview.ReadPinnedContext(page, g.Page, start)
	default:
		t, err = alertview.ReadPinnedTimeline(page, g.Page, start)
	}
	if err != nil {
		return panelData{}, 0, alertview.ErrUnavailable
	}
	view := panelData{
		Group: groupName(t.Group), Alerts: timelinePanel(t),
		MeasuredAt: time.Unix(t.At, 0).UTC().Format(time.RFC3339),
	}
	if g.ReadContext {
		context := &alertContext{Windows: windows}
		for _, w := range windows {
			if w.Count > 1 {
				context.Repeated++
			}
			if w.Between > 0 {
				context.WithOverlap++
			}
			if w.Tied > 0 {
				context.WithTies++
			}
		}
		if context.Repeated > 0 {
			// Index repeated groups once. Rows already carry the authorized
			// order, including the original page order for equal timestamps.
			index := make(map[int]int, context.Repeated)
			for _, w := range windows {
				if w.Count > 1 {
					index[w.Group] = len(context.History)
					context.History = append(context.History, receiptHistory{ReceiptWindow: w, Rows: make([]alertReceipt, 0, w.Count)})
				}
			}
			for _, row := range view.Alerts.Rows {
				if i, ok := index[row.Group]; ok {
					history := &context.History[i]
					history.Rows = append(history.Rows, row)
				}
			}
		}
		view.Alerts.Context = context
	}
	return view, t.Until, nil
}
