package fleetconsole

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
)

// AlertGrant authorizes a timeline under a separately authenticated
// viewer policy. A summary or rate grant cannot be used here. Any change
// to the selection, collector or upstream authority must revoke the grant.
// Filtered requires a specific, nonempty query. Reject a query without
// this flag too, so a partially populated grant cannot expand access.
type AlertGrant struct {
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

func (a AlertAccess) authorize(now time.Time) (string, bool) {
	g := a.Grant
	if g.Filtered != (g.Query != (alertview.SummaryQuery{})) ||
		!g.Enabled || g.Revoked || !g.ReadTimeline || !g.ReadGrouping || !g.ReadCoverage ||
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

type alertPanel struct {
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

func newAlertPanel(t alertview.ReceiptTimeline) *alertPanel {
	c := t.Coverage
	p := &alertPanel{
		Peers: t.Peers, Gaps: t.Gaps, Missing: c.Missing,
		Reporting: t.Peers - c.Missing, Deferred: c.Deferred, NotRequested: c.NotRequested,
		Rows: make([]alertReceipt, 0, len(t.Rows)),
		Sources: []alertSource{
			{"Logs", c.Logs}, {"Audit", c.Audit}, {"File notifications", c.Notifications},
			{"Reconciliation", c.Reconciliation}, {"Filtering", c.Filtering},
		},
	}
	q := t.Query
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
	if current == nil || len(data) == 0 || len(data) > v5.MaxTriageBytes {
		return nil, alertview.ErrUnavailable
	}
	page := bytes.Clone(data)
	first, start, err := current()
	if err != nil || !bytes.Equal(data, page) {
		return nil, alertview.ErrUnavailable
	}
	start = start.UTC()
	role, ok := first.authorize(start)
	if !ok {
		return nil, alertview.ErrUnavailable
	}
	var t alertview.ReceiptTimeline
	var windows []v5.ReceiptWindow
	g := first.Grant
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
		return nil, alertview.ErrUnavailable
	}
	view := panelData{
		Group: groupName(t.Group), Role: role, Alerts: newAlertPanel(t),
		MeasuredAt: time.Unix(t.At, 0).UTC().Format(time.RFC3339),
		ReadAt:     start.Format(time.RFC3339Nano),
	}
	if first.Grant.ReadContext {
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
	var out bytes.Buffer
	if view.Group == "" || ratesPage.Execute(&out, view) != nil {
		return nil, alertview.ErrUnavailable
	}
	last, end, err := current()
	end = end.UTC()
	if err != nil || last.utc() != first.utc() || end.Before(start) || end.Unix() >= t.Until || !bytes.Equal(data, page) {
		return nil, alertview.ErrUnavailable
	}
	if _, ok := last.authorize(end); !ok {
		return nil, alertview.ErrUnavailable
	}
	return out.Bytes(), nil
}
