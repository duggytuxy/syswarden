package alertview

import (
	"slices"
	"strconv"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
)

// AlertGrant authorizes disclosure of one historical evaluation within the
// complete ordered fleet page. ScopeSHA256 and Revision identify the private
// viewer update, separate from the fleet selection and journal checkpoint.
type AlertGrant struct {
	Page             ReadContext
	Identity         v5.NodeIdentity
	ScopeSHA256      string
	Revision         uint64
	CheckpointSHA256 string
	Evaluation       incident.EvaluationPin
}

// ReadAlert binds the same observation to both the authorized page and the
// authenticated journal. Resolve the grant from trusted local state on each
// call, separately from submitted records. The replay plan, supplemental
// records and checkpoint authority must be independently authorized too.
// Do not modify the fleet, page inputs or history during this operation.
func ReadAlert(current func() (AlertGrant, error), fleet v5.FleetStateView, inputs []Input, history incident.Input) ([]byte, error) {
	if current == nil {
		return nil, ErrUnavailable
	}
	a, err := current()
	if err != nil || a.Page.Access != Authorized {
		return nil, ErrUnavailable
	}
	if len(a.Page.Pins) > MaxInputs || a.Identity != history.Identity ||
		a.CheckpointSHA256 != history.Segment.Expected.PreviousSHA256 || !fleet.AssessedAt().Equal(a.Page.Now) {
		return nil, ErrInvalidView
	}
	// A provider can reuse its private slice when refreshing the grant.
	a.Page.Pins = slices.Clone(a.Page.Pins)
	page, err := Project(a.Page, fleet, inputs)
	if err != nil {
		return nil, err
	}
	p := a.Evaluation
	selected := slices.IndexFunc(a.Page.Pins, func(pin Pin) bool {
		return pin.Identity == a.Identity && pin.EventID == p.Event.RecordID && pin.SHA256 == p.Event.SHA256
	})
	if selected < 0 {
		return nil, ErrInvalidView
	}
	pin := a.Page.Pins[selected]
	key := rowKey(pin)
	index := slices.IndexFunc(page.Rows, func(r Row) bool { return r.Key == key })
	if index < 0 {
		return nil, ErrInvalidView
	}
	row := page.Rows[index]
	explanation, err := incident.ReviewAlert(history, p)
	if err != nil || explanation.CheckpointSHA256 != a.CheckpointSHA256 ||
		explanation.Observation.SourceID != (v5.Field{State: v5.Present, Value: pin.SourceID}) ||
		explanation.Observation.ReceivedAt != row.ReceivedAt {
		return nil, ErrInvalidView
	}
	// A decision may have been withdrawn while the journal was being read.
	// A different selection or an extended grant requires a new read.
	b, err := current()
	if err != nil || !a.sameRead(b) {
		return nil, ErrUnavailable
	}
	return a.encode(row, explanation, b.Page.Now.UTC())
}

func (a AlertGrant) sameRead(b AlertGrant) bool {
	return b.Page.Access == Authorized && !b.Page.Now.Before(a.Page.Now) && b.Page.Now.Before(a.Page.ValidUntil) &&
		a.Page.ValidUntil.Equal(b.Page.ValidUntil) && a.Page.MaxAge == b.Page.MaxAge &&
		a.Page.Selection == b.Page.Selection && slices.Equal(a.Page.Pins, b.Page.Pins) &&
		a.Identity == b.Identity && a.ScopeSHA256 == b.ScopeSHA256 && a.Revision == b.Revision &&
		a.CheckpointSHA256 == b.CheckpointSHA256 && a.Evaluation == b.Evaluation
}

func (a AlertGrant) encode(r Row, x incident.AlertExplanation, at time.Time) ([]byte, error) {
	seq, err := strconv.ParseUint(x.Observation.Sequence, 10, 64)
	if err != nil {
		return nil, ErrInvalidView
	}
	received, err := time.Parse(time.RFC3339Nano, r.ReceivedAt)
	if err != nil {
		return nil, ErrInvalidView
	}
	until := min(a.Page.ValidUntil.Unix(), a.Page.Now.Unix()+v5.AlertReviewSeconds)
	// A fresh receipt cannot remain fresh past its original deadline. A stale
	// receipt can still be reviewed as history without renewing its lifetime.
	receipt := v5.Stale
	if limit := received.Add(a.Page.MaxAge); at.Before(limit) {
		receipt = v5.Present
		until = min(until, limit.Unix())
	}
	if until <= at.Unix() {
		return nil, ErrUnavailable
	}
	data, err := v5.EncodeAlertReview(v5.AlertReview{
		Scope: a.ScopeSHA256, Revision: a.Revision, At: at.Unix(), Until: until, Identity: a.Identity,
		IncidentID: x.IncidentID, EventSHA256: a.Evaluation.Event.SHA256, DecisionSHA256: a.Evaluation.Decision.SHA256,
		Sequence: seq, ReceiptState: receipt, ClockQuality: r.ClockQuality, Layer: r.Layer, ObservedSeverity: r.Severity,
		Verdict: x.Verdict, DecisionSeverity: x.DecisionSeverity, Bound: x.Bound, Degraded: x.Degraded,
		Evaluations: x.Evaluations, Unbound: x.Unbound, MissingClaims: x.MissingClaims,
		Contradicting: x.Contradicting, MissingSources: x.MissingSources,
	})
	if err != nil {
		return nil, ErrInvalidView
	}
	return data, nil
}
