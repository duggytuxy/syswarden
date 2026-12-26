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
// rollback with the owned effect still measured. Keep the bytes private.
// Other failures and uncertain effects require ordinary failure recording.
func (r Receipt) PrepareRollbackFailure(unrelatedSHA256 string, check OutcomeInspection) (Observation, []byte, error) {
	if r.reviewOnly || check.Event != Failed {
		return Observation{}, nil, ErrTransition
	}
	_, observation, raw, err := r.outcomeStep(unrelatedSHA256, check, unresolvedRollback)
	return observation, raw, err
}

// RollbackInspection pairs independently protected history pins with a
// fresh resolution of the original plan against actual ownership, target,
// access safeguards and current policy. An optional coverage assessment
// cannot supply any of those checks.
type RollbackInspection struct {
	OutcomePins                         `json:"-"`
	Plan                                Plan                        `json:"-"`
	ObservedAt                          int64                       `json:"-"`
	StateSHA256, CurrentUnrelatedSHA256 string                      `json:"-"`
	AccessPreserved                     bool                        `json:"-"`
	Coverage                            observation.LocalAssessment `json:"-"`
}

// RollbackReview separates a point measurement from an incomplete signed
// history. It cannot confirm who changed the state, when or how.
type RollbackReview struct {
	OfflineIncidentReport   `json:"-"`
	Kind, ObservedState     string                    `json:"-"`
	ObservedAt, EffectUntil int64                     `json:"-"`
	Timeline                []OutcomeStep             `json:"-"`
	Coverage                observation.LocalCoverage `json:"-"`
}

// ReviewUnresolvedRollback compares two fresh local inspections around
// replay of the exact network history and its current incident publication.
// Independently authorize these reads and keep the original private files
// under one exclusive lease. Never infer permission to retry or append.
func (v OfflineReview) ReviewUnresolvedRollback(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (RollbackInspection, time.Time, error)) (RollbackReview, error) {
	p := v.Request.Trust.Expected
	if current == nil || (p.Kind != Block && p.Kind != Isolate) || len(files) < 3 {
		return RollbackReview{}, ErrProjection
	}
	var latest RollbackInspection
	var coverage observation.LocalCoverage
	calls := 0
	result, err := v.verifyInspections(directory, incoming, basis.WithCustody(source), files, unresolvedRollback, nil, func() (OutcomePins, time.Time, error) {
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
		return RollbackReview{}, ErrProjection
	}
	state := "effect_present"
	if latest.StateSHA256 == p.BeforeSHA256 {
		state = "original_state"
	}
	return RollbackReview{
		OfflineIncidentReport: result.OfflineIncidentReport, Kind: p.Kind, ObservedState: state,
		ObservedAt: latest.ObservedAt, EffectUntil: p.EffectExpiresAt, Timeline: result.Timeline, Coverage: coverage,
	}, nil
}
