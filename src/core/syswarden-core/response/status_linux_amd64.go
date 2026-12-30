//go:build linux && amd64

package response

import (
	"encoding/json"
	"os"

	"syswarden-core/journal"
)

// ReadPending requires a fresh inspection and an independently authorized
// incident display. Keep the original request, current journal and log under
// one private lease. A missing receipt is allowed after restart. A pending
// record does not establish that an interrupted host operation never ran.
func (r IncidentReview) ReadPending(source journal.CustodiedWindow, current func() (IncidentAccess, PendingInspection, error)) ([]byte, error) {
	if current == nil {
		return nil, ErrProjection
	}
	r.Basis = r.Basis.WithCustody(source)
	snapshot, same := r.freezeRead()
	if same == nil {
		return nil, ErrProjection
	}
	a, first, err := current()
	if err != nil || !same() {
		return nil, ErrProjection
	}
	checks := reviewChecks{sameInputs: same, status: func(receipt Receipt, at int64) bool {
		return receipt.phase == started && first.matches(snapshot.Request, receipt, at)
	}}
	proof, alert, err := snapshot.verify(a, checks, func() bool {
		last, inspection, err := current()
		return err == nil && last == a && inspection == first
	})
	// Both peer assessments must fall in the same inspection second.
	// An older pending history remains eligible only for separate review.
	if err != nil || proof.At != first.Inspection.ObservedAt {
		return nil, ErrProjection
	}
	proof.Until = min(proof.Until, proof.ApprovalUntil)
	return json.Marshal(incidentFrame(proof, alert))
}

// ReadOutcome requires the original private inspections for a verified
// application or confirmed rollback. Authorize all reads before entry and
// hold exclusive custody through delivery. Resolve the incident disclosure
// and inspection pins independently on both calls. No inspection, receipt
// or authority to export leaves this historical display.
func (r IncidentReview) ReadOutcome(source journal.CustodiedWindow, files []*os.File, current func() (IncidentAccess, OutcomePins, error)) ([]byte, error) {
	return r.readInspections(source, files, confirmedOutcome, current)
}

// ReadExpiry checks the same three inspections as VerifyReceivedExpiry.
// The authorized peer display keeps its existing redacted format. Only
// the private offline comparison may report the measured owned state.
func (r IncidentReview) ReadExpiry(source journal.CustodiedWindow, files []*os.File, current func() (IncidentAccess, OutcomePins, error)) ([]byte, error) {
	return r.readInspections(source, files, networkExpiry, current)
}

// ReadUnresolvedRollback reconstructs a network rollback intent with no
// confirmed result. Only the historical explanation and missing result
// reach the display. A separate local comparison requires fresh inspection.
func (r IncidentReview) ReadUnresolvedRollback(source journal.CustodiedWindow, files []*os.File, current func() (IncidentAccess, OutcomePins, error)) ([]byte, error) {
	return r.readInspections(source, files, unresolvedRollback, current)
}

// ReadUnverifiedApplication reconstructs an application without a signed
// verification. Keep the point measurements out of the historical display.
func (r IncidentReview) ReadUnverifiedApplication(source journal.CustodiedWindow, files []*os.File, current func() (IncidentAccess, OutcomePins, error)) ([]byte, error) {
	return r.readInspections(source, files, unverifiedApplication, current)
}

func (r IncidentReview) readInspections(source journal.CustodiedWindow, files []*os.File, purpose inspectionPurpose,
	current func() (IncidentAccess, OutcomePins, error)) ([]byte, error) {
	if current == nil {
		return nil, ErrProjection
	}
	raw, retained := watchInspections(files, purpose)
	if retained == nil {
		return nil, ErrProjection
	}
	r.Basis = r.Basis.WithCustody(source)
	snapshot, unchanged := r.freezeRead()
	if unchanged == nil || !retained() {
		return nil, ErrProjection
	}
	same := guardCustody(retained, unchanged)
	a, first, err := current()
	if err != nil || !same() || first.IncidentPins != a.IncidentPins || first.ApprovalSHA256 != a.ApprovalSHA256 ||
		first.HeadSHA256 != a.HeadSHA256 || first.CapsuleSHA256 != a.CapsuleSHA256 {
		return nil, ErrProjection
	}
	checks := reviewChecks{sameInputs: same, status: func(receipt Receipt, _ int64) bool {
		v := OfflineReview{Request: snapshot.Request, ApprovalSHA256: first.ApprovalSHA256, HeadSHA256: first.HeadSHA256}
		outcome, err := v.reconstructOutcome(first, raw, purpose, "")
		return err == nil && len(outcome.Timeline) == len(raw)+1 && outcome.Timeline[len(raw)].Event == receipt.phase
	}}
	proof, alert, err := snapshot.verify(a, checks, func() bool {
		last, pins, err := current()
		return err == nil && last == a && pins == first
	})
	if err != nil {
		return nil, ErrProjection
	}
	return json.Marshal(incidentFrame(proof, alert))
}
