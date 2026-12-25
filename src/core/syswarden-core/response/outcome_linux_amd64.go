//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
)

const (
	outcomeSchema   = "syswarden.private-response-inspection.v1"
	maxOutcomeBytes = 4096
)

// OutcomeInspection is a private verifier observation. Resolve the actual
// target, safeguards, owned state and unaffected policy independently at
// every step. Copying expected values from the plan establishes no effect.
type OutcomeInspection struct {
	Event                            Event
	At                               int64
	PlanSHA256, PreviousSHA256       string
	Identity                         v5.NodeIdentity
	Scope                            v5.ControlScope
	Kind, Address                    string
	Access                           AccessChecks
	Artifact                         Artifact
	ProcedureSHA256, StateSHA256     string
	OwnershipSHA256, UnrelatedSHA256 string
	AccessPreserved                  bool
}

// Only PrepareOutcome should produce the private document for storage.
// Accidental use in a JSON response must not disclose a target or address.
func (OutcomeInspection) MarshalJSON() ([]byte, error) { return nil, ErrProjection }

type storedInspection OutcomeInspection

type outcomeDocument struct {
	Schema     string
	Inspection storedInspection
}

// PrepareOutcome checks an authenticated observation for an acknowledged
// attempt. Retain the returned bytes privately and protect their digest
// independently before using Record. Nothing is written or executed here.
// Failed and partial observations still require ordinary failure recording.
func (r Receipt) PrepareOutcome(unrelatedSHA256 string, check OutcomeInspection) (Observation, []byte, error) {
	if r.reviewOnly {
		return Observation{}, nil, ErrTransition
	}
	_, observation, raw, err := r.outcomeStep(unrelatedSHA256, check)
	return observation, raw, err
}

// On a disposable copy, require the unaffected-policy pin to be separate
// from all plan commitments, heads and earlier verifier records. Do not
// consume one of the transaction's observation slots for this baseline.
func (r Receipt) independentBaseline(pin string) bool {
	return nonzeroPin(pin) && r.rememberEvidence(Observation{EvidenceSHA256: pin})
}

func (r Receipt) outcomeStep(unrelated string, check OutcomeInspection) (Receipt, Observation, []byte, error) {
	p := r.plan
	if !nonzeroPin(r.head) || check.PlanSHA256 != r.planHash || check.PreviousSHA256 != r.head ||
		check.Identity != p.Identity || check.Scope != p.Scope || check.Kind != p.Kind ||
		check.Address != p.Address || check.Access != p.Access || check.Artifact != p.Artifact ||
		check.OwnershipSHA256 != p.OwnershipSHA256 || !check.AccessPreserved ||
		check.UnrelatedSHA256 != unrelated || !r.independentBaseline(unrelated) {
		return Receipt{}, Observation{}, nil, ErrTransition
	}
	procedure, state := p.VerificationSHA256, p.AfterSHA256
	switch check.Event {
	case Applied, Verified:
	case Expired:
		// This profile documents an owned effect still present at expiry.
		// Expiry alone cannot attest cleanup.
		if r.phase != Verified {
			return Receipt{}, Observation{}, nil, ErrTransition
		}
		procedure = p.Access.LocalExpirySHA256
	case RollbackStarted:
		if r.phase != Verified && r.phase != Expired {
			return Receipt{}, Observation{}, nil, ErrTransition
		}
		procedure = p.RollbackSHA256
	case RolledBack:
		procedure, state = p.RollbackSHA256, p.BeforeSHA256
	default:
		return Receipt{}, Observation{}, nil, ErrTransition
	}
	if check.ProcedureSHA256 != procedure || check.StateSHA256 != state {
		return Receipt{}, Observation{}, nil, ErrTransition
	}
	raw, err := json.Marshal(outcomeDocument{Schema: outcomeSchema, Inspection: storedInspection(check)})
	if err != nil || len(raw) > maxOutcomeBytes {
		return Receipt{}, Observation{}, nil, ErrTransition
	}
	o := Observation{Event: check.Event, At: check.At, PlanSHA256: check.PlanSHA256, PreviousSHA256: check.PreviousSHA256,
		StateSHA256: state, EvidenceSHA256: fingerprint(raw), OwnershipSHA256: check.OwnershipSHA256, AccessPreserved: true}
	next, _, err := advance(r, o)
	if err != nil {
		return Receipt{}, Observation{}, nil, ErrTransition
	}
	return next, o, raw, nil
}

// Resolve OutcomePins independently of both received evidence and the local
// log. Reconfirm the selected approval, head and transfer at both lookups.
// Supply exactly one digest per inspection in order. Leave unused slots empty.
type OutcomePins struct {
	IncidentPins                              `json:"-"`
	ApprovalSHA256, HeadSHA256, CapsuleSHA256 string    `json:"-"`
	UnrelatedSHA256                           string    `json:"-"`
	InspectionSHA256                          [5]string `json:"-"`
}

type OutcomeStep struct {
	Event Event `json:"-"`
	At    int64 `json:"-"`
}

// OutcomeReview is historical. Even a confirmed return to the original
// owned state does not establish timely cleanup or present protection.
type OutcomeReview struct {
	OfflineIncidentReport   `json:"-"`
	Kind                    string        `json:"-"`
	Timeline                []OutcomeStep `json:"-"`
	RestoredAtOrAfterExpiry bool          `json:"-"`
}

// Reconstruct the entire chain without reading the disputed transaction.
// The general state machine also accepts partial and unverified paths.
// Require a distinct verification before any rollback in this comparison.
func (v OfflineReview) reconstructOutcome(pins OutcomePins, raw [][]byte) (OutcomeReview, error) {
	at := v.Request.Inspection.ObservedAt
	base, err := v.Request.authorize(at)
	if err != nil || base.approvalHash != v.ApprovalSHA256 {
		return OutcomeReview{}, ErrProjection
	}
	r, _, err := advance(base, base.intent(at))
	if err != nil {
		return OutcomeReview{}, ErrProjection
	}
	result := OutcomeReview{Kind: r.plan.Kind, Timeline: []OutcomeStep{{Event: started, At: at}}}
	for i, pin := range pins.InspectionSHA256 {
		if i >= len(raw) {
			if pin != "" {
				return OutcomeReview{}, ErrProjection
			}
			continue
		}
		var doc outcomeDocument
		if !nonzeroPin(pin) || fingerprint(raw[i]) != pin || json.Unmarshal(raw[i], &doc) != nil {
			return OutcomeReview{}, ErrProjection
		}
		next, observation, canonical, err := r.outcomeStep(pins.UnrelatedSHA256, OutcomeInspection(doc.Inspection))
		if err != nil || !bytes.Equal(raw[i], canonical) {
			return OutcomeReview{}, ErrProjection
		}
		result.Timeline = append(result.Timeline, OutcomeStep{Event: observation.Event, At: observation.At})
		r = next
	}
	if r.head != v.HeadSHA256 || (r.phase != Verified && r.phase != RolledBack) {
		return OutcomeReview{}, ErrProjection
	}
	result.RestoredAtOrAfterExpiry = r.phase == RolledBack && r.at >= r.plan.EffectExpiresAt
	return result, nil
}

// VerifyReceivedOutcome compares one signed redacted capsule with the local
// incident, transaction and all original private inspections. The caller
// must authorize all reads before entry and retain exclusive custody until
// return. Only the capsule may cross the export boundary. No writer receipt,
// new head or authority to retry a change is returned.
func (v OfflineReview) VerifyReceivedOutcome(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File, current func() (OutcomePins, time.Time, error)) (OutcomeReview, error) {
	return v.verifyReceivedOutcome(directory, incoming, basis, files, nil, current)
}

// Both offline verification and peer disclosure require the same bounded,
// distinct, read-only inspection files through the last authority lookup.
func watchInspections(files []*os.File) ([][]byte, func() bool) {
	if len(files) < 2 || len(files) > len(OutcomePins{}.InspectionSHA256) {
		return nil, nil
	}
	raw := make([][]byte, len(files))
	stamps := make([]unix.Stat_t, len(files))
	for i, f := range files {
		data, st, ok := readPrivateEvidence(f, maxOutcomeBytes)
		if !ok {
			return nil, nil
		}
		for _, earlier := range stamps[:i] {
			if st.Dev == earlier.Dev && st.Ino == earlier.Ino {
				return nil, nil
			}
		}
		raw[i], stamps[i] = data, st
	}
	return raw, func() bool {
		for i, f := range files {
			again, st, ok := readPrivateEvidence(f, maxOutcomeBytes)
			if !ok || st != stamps[i] || !bytes.Equal(raw[i], again) {
				return false
			}
		}
		return true
	}
}

// A separate restore review also borrows the approval signature and
// current approver key. Recheck them alongside the private files.
func (v OfflineReview) verifyReceivedOutcome(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File,
	approval func() bool, current func() (OutcomePins, time.Time, error)) (OutcomeReview, error) {
	if current == nil {
		return OutcomeReview{}, ErrProjection
	}
	raw, retained := watchInspections(files)
	if retained == nil {
		return OutcomeReview{}, ErrProjection
	}
	checks := offlineChecks{inspections: func() bool {
		return (approval == nil || approval()) && retained()
	}}
	var result OutcomeReview
	var first OutcomePins
	// Check the journal, approval, terminal head, trust, file stability
	// and clock around the same two lookups as an incident comparison.
	report, err := v.verifyReceivedIncident(directory, incoming, nil, basis, checks, func() (OfflineAppendPins, time.Time, error) {
		pins, now, err := current()
		if err != nil || pins.ApprovalSHA256 != v.ApprovalSHA256 || pins.HeadSHA256 != v.HeadSHA256 || pins.CapsuleSHA256 != v.CapsuleSHA256 {
			return OfflineAppendPins{}, time.Time{}, ErrProjection
		}
		if result.Timeline == nil {
			first = pins
			result, err = v.reconstructOutcome(pins, raw)
		} else if pins != first {
			err = ErrProjection
		}
		return OfflineAppendPins{IncidentPins: pins.IncidentPins}, now, err
	})
	if err != nil || len(result.Timeline) != len(raw)+1 || report.History != string(result.Timeline[len(raw)].Event) ||
		report.Evidence.Observation != capsule.Redacted ||
		(report.History == string(Verified) && report.Evidence.RollbackResult != capsule.NotApplicable) ||
		(report.History == string(RolledBack) && report.Evidence.RollbackResult != capsule.Redacted) {
		return OutcomeReview{}, ErrProjection
	}
	result.OfflineIncidentReport = report
	return result, nil
}
