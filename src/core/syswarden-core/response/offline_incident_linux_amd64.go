//go:build linux && amd64

package response

import (
	"os"
	"time"

	"syswarden-core/capsule"
	"syswarden-core/incident"
)

// OfflineIncidentReport is a private local comparison. Explanation comes
// from independent journal replay. The received capsule does not supply
// display text or attest to ongoing protection.
type OfflineIncidentReport struct {
	Evidence    capsule.Report `json:"-"`
	History     string         `json:"-"`
	Explanation []string       `json:"-"`
}

// VerifyReceivedIncident binds one redacted capsule to a local transaction
// and its signed incident journal without a peer connection. Authorize the
// private reads separately and hold the original inputs under one immutable
// lease. Resolve current authorization, independent pins and trusted time
// before and after replay. No receipt or transferable frame is issued.
func (v OfflineReview) VerifyReceivedIncident(directory, incoming *os.File, basis incident.ResponseBasis, current func() (IncidentPins, time.Time, error)) (OfflineIncidentReport, error) {
	if current == nil {
		return OfflineIncidentReport{}, ErrProjection
	}
	return v.verifyReceivedIncident(directory, incoming, nil, basis, offlineChecks{}, func() (OfflineAppendPins, time.Time, error) {
		pins, now, err := current()
		return OfflineAppendPins{IncidentPins: pins}, now, err
	})
}

// OfflineProposal identifies an independently retained observation for a
// disputed write. Keep the proposal and its incident selection private.
type OfflineProposal struct {
	IncidentPins `json:"-"`
	Proposed     Observation `json:"-"`
}

// InspectReceivedAcknowledgement uses only the signed acknowledged prefix.
// The recipient must independently authorize the same private inputs as for
// VerifyReceivedIncident and retain the exact proposal outside the log.
// A byte match cannot sign a successor or establish that a host action ran.
func (v OfflineReview) InspectReceivedAcknowledgement(directory, prefix *os.File, basis incident.ResponseBasis, current func() (OfflineProposal, time.Time, error)) (AppendState, error) {
	if current == nil {
		return "", ErrProjection
	}
	var diagnostic appendProbe
	_, err := v.verifyReceivedIncident(directory, prefix, nil, basis, offlineChecks{diagnostic: &diagnostic}, func() (OfflineAppendPins, time.Time, error) {
		pins, now, err := current()
		return OfflineAppendPins{IncidentPins: pins.IncidentPins, Proposed: pins.Proposed}, now, err
	})
	if err != nil {
		return "", ErrProjection
	}
	return diagnostic.state, nil
}

// OfflineAppendPins must come from protected local records outside the
// disputed log. Neither capsule supplies its own expected head or proposal.
type OfflineAppendPins struct {
	IncidentPins                      `json:"-"`
	Proposed                          Observation `json:"-"`
	NextHeadSHA256, NextCapsuleSHA256 string      `json:"-"`
}

// VerifyReceivedAppend checks one disputed observation against two distinct
// redacted capsules. OfflineReview holds the acknowledged prefix pins.
// Resolve permission for both files, the proposal and successor pins under
// the same lease as VerifyReceivedIncident. Only the later report is returned.
func (v OfflineReview) VerifyReceivedAppend(directory, prefix, next *os.File, basis incident.ResponseBasis, current func() (OfflineAppendPins, time.Time, error)) (OfflineIncidentReport, error) {
	if next == nil {
		return OfflineIncidentReport{}, ErrProjection
	}
	return v.verifyReceivedIncident(directory, prefix, next, basis, offlineChecks{}, current)
}

// Only outcome comparisons borrow private inspection files. Check those
// files after each custody acquisition alongside the received capsule.
type offlineChecks struct {
	diagnostic  *appendProbe
	inspections func() bool
}

func (v OfflineReview) verifyReceivedIncident(directory, incoming, next *os.File, basis incident.ResponseBasis, checks offlineChecks, current func() (OfflineAppendPins, time.Time, error)) (OfflineIncidentReport, error) {
	if current == nil || directory == nil || incoming == nil || !nonzeroPin(v.CapsuleSHA256) {
		return OfflineIncidentReport{}, ErrProjection
	}
	raw, successor, retained := watchReceived(incoming, next)
	if retained == nil || fingerprint(raw) != v.CapsuleSHA256 {
		return OfflineIncidentReport{}, ErrProjection
	}
	source := IncidentReview{Directory: directory, Request: v.Request, Trust: v.Trust, Capsule: raw, Basis: basis}
	r, unchanged := source.freezeRead()
	if unchanged == nil || !r.separateJournalSigner() {
		return OfflineIncidentReport{}, ErrProjection
	}
	files := func() bool { return retained() && (checks.inspections == nil || checks.inspections()) }
	if !files() {
		return OfflineIncidentReport{}, ErrProjection
	}
	same := guardCustody(files, unchanged)
	pins, start, err := current()
	if err != nil || !same() || pins.PlanSHA256 != r.Request.Trust.PlanSHA256 || pins.IncidentSHA256 != r.Request.Trust.Expected.IncidentSHA256 {
		return OfflineIncidentReport{}, ErrProjection
	}
	probe := checks.diagnostic
	if next != nil {
		if !nonzeroPin(pins.NextHeadSHA256) || pins.NextHeadSHA256 == v.HeadSHA256 ||
			!nonzeroPin(pins.NextCapsuleSHA256) || fingerprint(successor) != pins.NextCapsuleSHA256 {
			return OfflineIncidentReport{}, ErrProjection
		}
		probe = &appendProbe{proposed: pins.Proposed}
	} else if probe != nil {
		probe.proposed = pins.Proposed
	}
	receipt, err := recoverReviewed(directory, r.Request, v.ApprovalSHA256, v.HeadSHA256, start.Unix(), probe)
	if err != nil {
		return OfflineIncidentReport{}, ErrProjection
	}
	assessed := r.Capsule
	report, err := verifyReview(receipt, r.Request, r.Trust, assessed, RedactedOnly, start.Unix())
	if err != nil || report.Complete || probe != nil && probe.proposed.At < report.SignedAt {
		return OfflineIncidentReport{}, ErrProjection
	}
	if next != nil {
		signed := signedSuccessor{head: pins.NextHeadSHA256, raw: successor}
		receipt, report, err = signed.verify(receipt, report, probe, r.Request, r.Trust, start.Unix())
		if err != nil {
			return OfflineIncidentReport{}, ErrProjection
		}
		assessed = successor
	}
	alert, err := pins.match(r.Request, r.Basis)
	if err != nil || !same() {
		return OfflineIncidentReport{}, ErrProjection
	}
	latest, end, err := current()
	if err != nil || latest != pins || end.UTC().Before(start.UTC()) || !same() {
		return OfflineIncidentReport{}, ErrProjection
	}
	// Report expiry at the end of replay, even when the signature and pins
	// are unchanged. A trust interval that ended during replay stops output.
	if end.Unix() != start.Unix() {
		report, err = verifyReview(receipt, r.Request, r.Trust, assessed, RedactedOnly, end.Unix())
		if err != nil || report.Complete {
			return OfflineIncidentReport{}, ErrProjection
		}
	}
	return OfflineIncidentReport{Evidence: report, History: receipt.State(), Explanation: incidentExplanation(alert)}, nil
}
