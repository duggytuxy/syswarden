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
	"syswarden-core/journal"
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

// Only the inspection preparation methods produce private storage documents.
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
	_, observation, raw, err := r.outcomeStep(unrelatedSHA256, check, confirmedOutcome)
	return observation, raw, err
}

// PrepareExpiry checks the measured owned state at or after a network
// deadline. It accepts either exact state from the signed plan after a
// separate verification. Neither observation establishes how the state
// arose or when it changed. Protect the private bytes as for PrepareOutcome.
func (r Receipt) PrepareExpiry(unrelatedSHA256 string, check OutcomeInspection) (Observation, []byte, error) {
	if r.reviewOnly || check.Event != Expired {
		return Observation{}, nil, ErrTransition
	}
	_, observation, raw, err := r.outcomeStep(unrelatedSHA256, check, networkExpiry)
	return observation, raw, err
}

type inspectionPurpose uint8

const (
	confirmedOutcome inspectionPurpose = iota + 1
	networkExpiry
	unresolvedRollback
	unverifiedApplication
	unverifiedExpiry
	unverifiedRollbackIntent
	unverifiedRollbackFailure
	unverifiedRollbackResult
	disputedVerifiedExpiry
	disputedVerifiedRollbackIntent
	disputedVerifiedRollbackOutcome
)

func (purpose inspectionPurpose) unverifiedRollback() bool {
	return purpose == unverifiedRollbackIntent || purpose == unverifiedRollbackFailure || purpose == unverifiedRollbackResult
}

func (purpose inspectionPurpose) requiresSignedPrefix() bool {
	return purpose == disputedVerifiedExpiry || purpose == disputedVerifiedRollbackIntent || purpose == disputedVerifiedRollbackOutcome ||
		purpose == unverifiedExpiry || purpose.unverifiedRollback()
}

// Check each historical observation separately. A later sighting of an
// effect cannot establish who owned it at an earlier failed step.
func (r Receipt) ownedNetworkEffect(o Observation) bool {
	p := r.plan
	return (p.Kind == Block || p.Kind == Isolate) && o.PlanSHA256 == r.planHash &&
		o.StateSHA256 == p.AfterSHA256 && o.OwnershipSHA256 == p.OwnershipSHA256 && o.AccessPreserved
}

// Only an intent can reach expiry without a previous measurement. Require
// the last application or verification to show the same owned effect even
// when the timer now reports the original state.
func (r Receipt) canInspectExpiry(beforeVerification bool) bool {
	if r.plan.Kind != Block && r.plan.Kind != Isolate {
		return false
	}
	if beforeVerification && r.phase == started {
		return r.observed == (Observation{})
	}
	required := Verified
	if beforeVerification {
		required = Applied
	}
	return r.phase == required && r.observed.Event == required && r.observed.At == r.at &&
		r.ownedNetworkEffect(r.observed)
}

// Neither a return to the original state nor a lingering effect can
// establish ownership or uninterrupted access at either earlier step.
func (r Receipt) ownedRollbackIntent() bool {
	return r.phase == RollbackStarted && r.rollback.Event == RollbackStarted &&
		r.ownedNetworkEffect(r.observed) && r.ownedNetworkEffect(r.rollback)
}

// On a disposable copy, require the unaffected-policy pin to be separate
// from all plan commitments, heads and earlier verifier records. Do not
// consume one of the transaction's observation slots for this baseline.
func (r Receipt) independentBaseline(pin string) bool {
	return nonzeroPin(pin) && r.rememberEvidence(Observation{EvidenceSHA256: pin})
}

func (r Receipt) outcomeStep(unrelated string, check OutcomeInspection, purpose inspectionPurpose) (Receipt, Observation, []byte, error) {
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
		if !r.canInspectExpiry(purpose == unverifiedExpiry || purpose.unverifiedRollback()) {
			return Receipt{}, Observation{}, nil, ErrTransition
		}
		procedure = p.Access.LocalExpirySHA256
		// Only the separate expiry comparisons can inspect an original
		// state here. A rollback history requires a lingering effect.
		if (purpose == networkExpiry || purpose == disputedVerifiedExpiry || purpose == unverifiedExpiry) && check.StateSHA256 == p.BeforeSHA256 {
			state = p.BeforeSHA256
		}
	case RollbackStarted:
		// Ordinary recording accepts a lingering effect after either expiry.
		// The separate unverified review also checks the replayed predecessor.
		eligible := r.phase == Verified || r.phase == Expired
		if purpose.unverifiedRollback() {
			eligible = r.phase == Applied || r.phase == Partial ||
				(r.phase == Expired && (r.expiredFrom == started || r.expiredFrom == Applied))
		}
		if !eligible || r.observed.Event != r.phase || !r.ownedNetworkEffect(r.observed) {
			return Receipt{}, Observation{}, nil, ErrTransition
		}
		procedure = p.RollbackSHA256
	case RolledBack:
		if !r.ownedRollbackIntent() {
			return Receipt{}, Observation{}, nil, ErrTransition
		}
		procedure, state = p.RollbackSHA256, p.BeforeSHA256
	case Partial, Failed:
		switch {
		case (purpose == unresolvedRollback || purpose == unverifiedRollbackFailure || purpose == disputedVerifiedRollbackOutcome) &&
			check.Event == Failed && r.phase == RollbackStarted:
			if !r.ownedRollbackIntent() {
				return Receipt{}, Observation{}, nil, ErrTransition
			}
			procedure = p.RollbackSHA256
		case purpose.unverifiedRollback() && check.Event == Partial && (r.phase == started || r.phase == Applied):
			// Preserve the verification procedure and measured effect.
		case purpose == unverifiedApplication && (r.phase == started || r.phase == Applied):
			// A failed operation may have effects. Preserve either exact
			// measurement without upgrading an incomplete application.
			if check.StateSHA256 == p.BeforeSHA256 {
				state = p.BeforeSHA256
			}
		default:
			return Receipt{}, Observation{}, nil, ErrTransition
		}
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

// ExpiryReview describes a single historical measurement. ObservedState
// is either "original_state" or "effect_present". It is never a rollback
// verdict. The last timeline entry records when the observation was made.
type ExpiryReview struct {
	OfflineIncidentReport `json:"-"`
	Kind, ObservedState   string        `json:"-"`
	EffectUntil           int64         `json:"-"`
	Timeline              []OutcomeStep `json:"-"`
}

type inspectionReview struct {
	OutcomeReview
	expiryState string
	proposed    Observation
	history     string
}

// Reconstruct the entire chain without reading the disputed transaction.
// Only the unverified rollback comparisons accept a rollback intent
// without an earlier verification. Preserve that gap even after restoration.
func (v OfflineReview) reconstructOutcome(pins OutcomePins, raw [][]byte, purpose inspectionPurpose, restoreDestination string) (inspectionReview, error) {
	at := v.Request.Inspection.ObservedAt
	base, err := v.Request.authorize(at)
	if err != nil || base.approvalHash != v.ApprovalSHA256 {
		return inspectionReview{}, ErrProjection
	}
	r, _, err := advance(base, base.intent(at))
	if err != nil {
		return inspectionReview{}, ErrProjection
	}
	result := inspectionReview{OutcomeReview: OutcomeReview{Kind: r.plan.Kind, Timeline: []OutcomeStep{{Event: started, At: at}}}}
	for i, pin := range pins.InspectionSHA256 {
		if i >= len(raw) {
			if pin != "" {
				return inspectionReview{}, ErrProjection
			}
			continue
		}
		var doc outcomeDocument
		if !nonzeroPin(pin) || fingerprint(raw[i]) != pin || json.Unmarshal(raw[i], &doc) != nil {
			return inspectionReview{}, ErrProjection
		}
		next, observation, canonical, err := r.outcomeStep(pins.UnrelatedSHA256, OutcomeInspection(doc.Inspection), purpose)
		if err != nil || !bytes.Equal(raw[i], canonical) {
			return inspectionReview{}, ErrProjection
		}
		result.Timeline = append(result.Timeline, OutcomeStep{Event: observation.Event, At: observation.At})
		if purpose.requiresSignedPrefix() {
			result.proposed = observation
		}
		r = next
	}
	// With two capsules the review pins the prefix and the independent
	// fresh inspection pins the exact successor.
	if purpose.requiresSignedPrefix() {
		if r.head != pins.HeadSHA256 || result.proposed.PreviousSHA256 != v.HeadSHA256 {
			return inspectionReview{}, ErrProjection
		}
	} else if r.head != v.HeadSHA256 {
		return inspectionReview{}, ErrProjection
	}
	// Only a separate restore decision supplies a destination. Its record
	// must identify the destination and owner independently of every
	// commitment in the reconstructed quarantine, including earlier heads.
	if restoreDestination != "" && (restoreDestination == pins.UnrelatedSHA256 ||
		restoreDestination == pins.CapsuleSHA256 || !r.independentBaseline(restoreDestination)) {
		return inspectionReview{}, ErrProjection
	}
	// A later rollback observation cannot replace the expiry measurement.
	if r.observed.Event == Expired {
		result.expiryState = "effect_present"
		if r.observed.StateSHA256 == r.plan.BeforeSHA256 {
			result.expiryState = "original_state"
		}
	}
	result.history = r.State()
	switch purpose {
	case confirmedOutcome:
		if r.phase != Verified && r.phase != RolledBack {
			return inspectionReview{}, ErrProjection
		}
		result.RestoredAtOrAfterExpiry = r.phase == RolledBack && r.at >= r.plan.EffectExpiresAt
	case networkExpiry, disputedVerifiedExpiry:
		if r.phase != Expired || r.expiredFrom != Verified || len(raw) != 3 {
			return inspectionReview{}, ErrProjection
		}
	case unverifiedExpiry:
		if r.phase != Expired || len(raw) < 1 || len(raw) > 2 {
			return inspectionReview{}, ErrProjection
		}
	case unresolvedRollback:
		if r.phase != RollbackStarted && (r.phase != Failed || r.rollback.Event != Failed) {
			return inspectionReview{}, ErrProjection
		}
	case disputedVerifiedRollbackIntent, unverifiedRollbackIntent:
		if r.phase != RollbackStarted || r.rollback != result.proposed {
			return inspectionReview{}, ErrProjection
		}
	case disputedVerifiedRollbackOutcome:
		if (r.phase != RolledBack && r.phase != Failed) || r.rollback != result.proposed {
			return inspectionReview{}, ErrProjection
		}
	case unverifiedRollbackFailure:
		if r.phase != Failed || r.rollback != result.proposed {
			return inspectionReview{}, ErrProjection
		}
	case unverifiedRollbackResult:
		if r.phase != RolledBack || r.rollback != result.proposed {
			return inspectionReview{}, ErrProjection
		}
	case unverifiedApplication:
		if r.rollback.Event != "" || (r.phase != Applied && r.phase != Partial && r.phase != Failed) {
			return inspectionReview{}, ErrProjection
		}
	default:
		return inspectionReview{}, ErrProjection
	}
	return result, nil
}

// VerifyReceivedOutcome compares one signed redacted capsule with the local
// incident, transaction and all original private inspections. The caller
// must authorize all reads before entry and retain exclusive custody until
// return. Only the capsule may cross the export boundary. No writer receipt,
// new head or authority to retry a change is returned.
func (v OfflineReview) VerifyReceivedOutcome(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File, current func() (OutcomePins, time.Time, error)) (OutcomeReview, error) {
	result, err := v.verifyInspections(directory, incoming, basis, files, confirmedOutcome, inspectionBindings{}, current)
	return result.OutcomeReview, err
}

// VerifyReceivedExpiry compares three private inspections with the signed
// redacted expiry capsule and the current custodied incident publication.
// Authorize the private reads separately and hold the original inputs under
// one immutable lease. No rollback verdict, receipt or transfer is issued.
func (v OfflineReview) VerifyReceivedExpiry(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File,
	source journal.CustodiedWindow, current func() (OutcomePins, time.Time, error)) (ExpiryReview, error) {
	result, err := v.verifyInspections(directory, incoming, basis.WithCustody(source), files, networkExpiry, inspectionBindings{}, current)
	if err != nil {
		return ExpiryReview{}, ErrProjection
	}
	return ExpiryReview{OfflineIncidentReport: result.OfflineIncidentReport, Kind: result.Kind, ObservedState: result.expiryState,
		EffectUntil: v.Request.Trust.Expected.EffectExpiresAt, Timeline: result.Timeline}, nil
}

// Both offline verification and peer disclosure require the same bounded,
// distinct, read-only inspection files through the last authority lookup.
func watchInspections(files []*os.File, purpose inspectionPurpose) ([][]byte, func() bool) {
	minFiles, maxFiles := 2, len(OutcomePins{}.InspectionSHA256)
	switch purpose {
	case unverifiedApplication, unverifiedExpiry:
		minFiles, maxFiles = 1, 2
	case networkExpiry, disputedVerifiedExpiry:
		minFiles, maxFiles = 3, 3
	case unresolvedRollback:
		minFiles = 3
	case disputedVerifiedRollbackIntent:
		minFiles, maxFiles = 3, 4
	case disputedVerifiedRollbackOutcome:
		minFiles = 4
	case unverifiedRollbackIntent:
		maxFiles = 3
	case unverifiedRollbackFailure, unverifiedRollbackResult:
		minFiles, maxFiles = 3, 4
	case confirmedOutcome:
	default:
		return nil, nil
	}
	if len(files) < minFiles || len(files) > maxFiles {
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

// A quarantine restore borrows an additional approval. A disputed append
// must extend a separately pinned and signed prefix by one step.
type inspectionBindings struct {
	approval           func() bool
	restoreDestination string
	successor          *os.File
}

func (v OfflineReview) verifyInspections(directory, incoming *os.File, basis incident.ResponseBasis, files []*os.File,
	purpose inspectionPurpose, bindings inspectionBindings, current func() (OutcomePins, time.Time, error)) (inspectionReview, error) {
	if current == nil || (bindings.successor != nil) != purpose.requiresSignedPrefix() {
		return inspectionReview{}, ErrProjection
	}
	raw, retained := watchInspections(files, purpose)
	if retained == nil {
		return inspectionReview{}, ErrProjection
	}
	checks := offlineChecks{inspections: func() bool {
		return (bindings.approval == nil || bindings.approval()) && retained()
	}}
	var result inspectionReview
	var first OutcomePins
	// Check the journal, approval, terminal head, trust, file stability
	// and clock around the same two lookups as an incident comparison.
	report, err := v.verifyReceivedIncident(directory, incoming, bindings.successor, basis, checks, func() (OfflineAppendPins, time.Time, error) {
		pins, now, err := current()
		if err != nil || pins.ApprovalSHA256 != v.ApprovalSHA256 {
			return OfflineAppendPins{}, time.Time{}, ErrProjection
		}
		if !purpose.requiresSignedPrefix() && (pins.HeadSHA256 != v.HeadSHA256 || pins.CapsuleSHA256 != v.CapsuleSHA256) {
			return OfflineAppendPins{}, time.Time{}, ErrProjection
		}
		if result.Timeline == nil {
			first = pins
			result, err = v.reconstructOutcome(pins, raw, purpose, bindings.restoreDestination)
		} else if pins != first {
			err = ErrProjection
		}
		appendPins := OfflineAppendPins{IncidentPins: pins.IncidentPins}
		if purpose.requiresSignedPrefix() {
			appendPins.Proposed = result.proposed
			appendPins.NextHeadSHA256, appendPins.NextCapsuleSHA256 = pins.HeadSHA256, pins.CapsuleSHA256
		}
		return appendPins, now, err
	})
	rollback := capsule.NotApplicable
	if purpose == unresolvedRollback || purpose == disputedVerifiedRollbackIntent || purpose == unverifiedRollbackIntent ||
		purpose == unverifiedRollbackFailure || (purpose == disputedVerifiedRollbackOutcome && result.history == string(Failed)) {
		rollback = capsule.Missing
	} else if result.history == string(RolledBack) {
		rollback = capsule.Redacted
	}
	if err != nil || len(result.Timeline) != len(raw)+1 || report.History != result.history ||
		report.Evidence.Observation != capsule.Redacted ||
		(result.expiryState != "" && (!report.Evidence.EffectExpired || !report.Evidence.ApprovalExpired)) ||
		report.Evidence.RollbackResult != rollback {
		return inspectionReview{}, ErrProjection
	}
	result.OfflineIncidentReport = report
	return result, nil
}
