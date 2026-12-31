//go:build linux && amd64

package response

import (
	"os"
	"time"

	"syswarden-core/incident"
	"syswarden-core/journal"
	"syswarden-core/observation"
)

// PrepareRollbackFailure prepares a private record for a failed network
// rollback with the same owned effect at application or expiry, rollback
// intent and failure. Keep the bytes private.
// Other failures and uncertain effects require ordinary failure recording.
func (r Receipt) PrepareRollbackFailure(unrelatedSHA256 string, check OutcomeInspection) (Observation, []byte, error) {
	if r.reviewOnly || check.Event != Failed {
		return Observation{}, nil, ErrTransition
	}
	_, observation, raw, err := r.outcomeStep(unrelatedSHA256, check, unresolvedRollback)
	return observation, raw, err
}

// PrepareApplicationFailure checks one partial or failed observation
// before verification. Preserve the private bytes and their digest as for
// PrepareOutcome. Other states still require ordinary failure recording.
func (r Receipt) PrepareApplicationFailure(unrelatedSHA256 string, check OutcomeInspection) (Observation, []byte, error) {
	if r.reviewOnly || (check.Event != Failed && check.Event != Partial) {
		return Observation{}, nil, ErrTransition
	}
	_, observation, raw, err := r.outcomeStep(unrelatedSHA256, check, unverifiedApplication)
	return observation, raw, err
}

// PrepareUnverifiedExpiry checks one network expiry measurement immediately
// after intent or application. Retain the signed prefix and protect the
// private record and digest before Record. This cannot supply verification.
func (r Receipt) PrepareUnverifiedExpiry(unrelatedSHA256 string, check OutcomeInspection) (Observation, []byte, error) {
	if r.reviewOnly || check.Event != Expired {
		return Observation{}, nil, ErrTransition
	}
	_, observation, raw, err := r.outcomeStep(unrelatedSHA256, check, unverifiedExpiry)
	return observation, raw, err
}

// PrepareUnverifiedRollbackIntent checks a private inspection of an owned
// network effect after application, partial application or an expiry
// without verification. Retain the signed prefix and private bytes
// independently before Record. This grants no permission to change the host.
func (r Receipt) PrepareUnverifiedRollbackIntent(unrelatedSHA256 string, check OutcomeInspection) (Observation, []byte, error) {
	if r.reviewOnly || check.Event != RollbackStarted {
		return Observation{}, nil, ErrTransition
	}
	_, observation, raw, err := r.outcomeStep(unrelatedSHA256, check, unverifiedRollbackIntent)
	return observation, raw, err
}

// EffectInspection pairs independently protected history pins with a
// fresh resolution of the original plan against actual ownership, target,
// access safeguards and current policy. An optional coverage assessment
// cannot supply any of those checks.
type EffectInspection struct {
	OutcomePins                         `json:"-"`
	Plan                                Plan                        `json:"-"`
	ObservedAt                          int64                       `json:"-"`
	StateSHA256, CurrentUnrelatedSHA256 string                      `json:"-"`
	AccessPreserved                     bool                        `json:"-"`
	Coverage                            observation.LocalAssessment `json:"-"`
}

// EffectReview separates a point measurement from the signed
// history. ExpiryInspectionState describes a signed expiry measurement
// when the timeline includes one. ObservedState describes the fresh
// comparison. Neither can confirm who changed the state, when or how.
type EffectReview struct {
	OfflineIncidentReport   `json:"-"`
	Kind, ObservedState     string                    `json:"-"`
	ExpiryInspectionState   string                    `json:"-"`
	ObservedAt, EffectUntil int64                     `json:"-"`
	Timeline                []OutcomeStep             `json:"-"`
	Coverage                observation.LocalCoverage `json:"-"`
}

// The rollback and application comparisons use the same local measurements.
type RollbackInspection = EffectInspection
type RollbackReview = EffectReview

// ReviewUnverifiedApplication compares the original application history
// with two fresh measurements. Authorize the private reads before entry
// and retain exclusive custody throughout. No effect or retry is approved.
func (v OfflineReview) ReviewUnverifiedApplication(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	return v.reviewEffect(directory, incoming, nil, basis.WithCustody(source), files, unverifiedApplication, current)
}

// ReviewDisputedExpiry compares a signed verification with exactly one
// disputed expiry append. Authorize both capsules and all three private
// inspections under one exclusive lease. The fresh state may differ from
// the timer measurement. Neither establishes rollback or authorizes retry.
func (v OfflineReview) ReviewDisputedExpiry(directory, prefix, successor *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	kind := v.Request.Trust.Expected.Kind
	if kind != Block && kind != Isolate {
		return EffectReview{}, ErrProjection
	}
	return v.reviewEffect(directory, prefix, successor, basis.WithCustody(source), files, disputedVerifiedExpiry, current)
}

// ReviewDisputedRollbackIntent compares a signed verification or a
// subsequent expiry with one disputed network rollback intent. Require
// the owned effect at both steps. A new measurement cannot establish a
// rollback result. Authorize the private reads under one exclusive lease.
func (v OfflineReview) ReviewDisputedRollbackIntent(directory, prefix, successor *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	kind := v.Request.Trust.Expected.Kind
	if kind != Block && kind != Isolate {
		return EffectReview{}, ErrProjection
	}
	return v.reviewEffect(directory, prefix, successor, basis.WithCustody(source), files, disputedVerifiedRollbackIntent, current)
}

// ReviewDisputedRollbackOutcome compares one signed success or failure
// with the acknowledged rollback intent following a verified application.
// Authorize the private reads under one exclusive lease. ObservedState is
// a fresh measurement, independent of the historical result in History.
func (v OfflineReview) ReviewDisputedRollbackOutcome(directory, prefix, successor *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	kind := v.Request.Trust.Expected.Kind
	if kind != Block && kind != Isolate {
		return EffectReview{}, ErrProjection
	}
	return v.reviewEffect(directory, prefix, successor, basis.WithCustody(source), files, disputedVerifiedRollbackOutcome, current)
}

// ReviewUnverifiedExpiry checks one signed expiry following a pending or
// applied network attempt. OfflineReview pins the prefix. Each fresh
// inspection must independently pin the successor and the private history.
// Authorize both transfers and all local reads under one exclusive lease.
// The comparison grants no permission to retry, compensate or export.
func (v OfflineReview) ReviewUnverifiedExpiry(directory, prefix, successor *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	kind := v.Request.Trust.Expected.Kind
	if kind != Block && kind != Isolate {
		return EffectReview{}, ErrProjection
	}
	return v.reviewEffect(directory, prefix, successor, basis.WithCustody(source), files, unverifiedExpiry, current)
}

// ReviewUnverifiedRollbackIntent compares a disputed rollback intent with
// the signed application or expiry prefix. Authorize both capsules and
// all private reads under one exclusive lease. The result remains missing
// even if the current state matches the original state.
func (v OfflineReview) ReviewUnverifiedRollbackIntent(directory, prefix, successor *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	kind := v.Request.Trust.Expected.Kind
	if kind != Block && kind != Isolate {
		return EffectReview{}, ErrProjection
	}
	return v.reviewEffect(directory, prefix, successor, basis.WithCustody(source), files, unverifiedRollbackIntent, current)
}

// ReviewUnverifiedRollbackFailure compares a signed network rollback intent
// with one disputed failure after an unverified application. Authorize both
// capsules and all private reads under one exclusive lease. A fresh return
// to the original state cannot supply a missing rollback confirmation.
func (v OfflineReview) ReviewUnverifiedRollbackFailure(directory, prefix, successor *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	kind := v.Request.Trust.Expected.Kind
	if kind != Block && kind != Isolate {
		return EffectReview{}, ErrProjection
	}
	return v.reviewEffect(directory, prefix, successor, basis.WithCustody(source), files, unverifiedRollbackFailure, current)
}

// ReviewUnverifiedRollbackResult compares a signed network rollback intent
// with one disputed return to the original owned state. The application
// still lacks verification. A fresh measurement may differ from that result.
// Authorize both capsules and the private inputs under one exclusive lease.
func (v OfflineReview) ReviewUnverifiedRollbackResult(directory, prefix, successor *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	kind := v.Request.Trust.Expected.Kind
	if kind != Block && kind != Isolate {
		return EffectReview{}, ErrProjection
	}
	return v.reviewEffect(directory, prefix, successor, basis.WithCustody(source), files, unverifiedRollbackResult, current)
}

// ReviewUnresolvedRollback compares two fresh local inspections around
// replay of the exact network history and its current incident publication.
// Independently authorize these reads and keep the original private files
// under one exclusive lease. Never infer permission to retry or append.
func (v OfflineReview) ReviewUnresolvedRollback(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (RollbackInspection, time.Time, error)) (RollbackReview, error) {
	kind := v.Request.Trust.Expected.Kind
	if kind != Block && kind != Isolate {
		return RollbackReview{}, ErrProjection
	}
	return v.reviewEffect(directory, incoming, nil, basis.WithCustody(source), files, unresolvedRollback, current)
}

func (v OfflineReview) reviewEffect(directory, incoming, successor *os.File, basis incident.ResponseBasis, files []*os.File,
	purpose inspectionPurpose, current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	if current == nil {
		return EffectReview{}, ErrProjection
	}
	p := v.Request.Trust.Expected
	var latest EffectInspection
	var coverage observation.LocalCoverage
	calls := 0
	result, err := v.verifyInspections(directory, incoming, basis, files, purpose, inspectionBindings{successor: successor}, func() (OutcomePins, time.Time, error) {
		check, now, err := current()
		if err != nil || check.ObservedAt != now.Unix() || check.Plan != p || !check.AccessPreserved ||
			check.CurrentUnrelatedSHA256 != check.UnrelatedSHA256 ||
			(check.StateSHA256 != p.BeforeSHA256 && check.StateSHA256 != p.AfterSHA256) {
			return OutcomePins{}, time.Time{}, ErrProjection
		}
		report, ok := check.Coverage.At(p.Identity, now.Unix())
		if !ok {
			return OutcomePins{}, time.Time{}, ErrProjection
		}
		calls++
		if calls > 1 {
			// Each measurement must be current at its own lookup. The
			// enclosing verifier checks the full clock for reversal.
			latest.ObservedAt = check.ObservedAt
			latest.Coverage.ObservedAt = check.Coverage.ObservedAt
			if latest != check || coverage != report {
				return OutcomePins{}, time.Time{}, ErrProjection
			}
		}
		latest, coverage = check, report
		return check.OutcomePins, now, nil
	})
	if err != nil || calls != 2 {
		return EffectReview{}, ErrProjection
	}
	state := "effect_present"
	if latest.StateSHA256 == p.BeforeSHA256 {
		state = "original_state"
	}
	return EffectReview{
		OfflineIncidentReport: result.OfflineIncidentReport, Kind: p.Kind, ObservedState: state, ExpiryInspectionState: result.expiryState,
		ObservedAt: latest.ObservedAt, EffectUntil: p.EffectExpiresAt, Timeline: result.Timeline, Coverage: coverage,
	}, nil
}
