package response

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/peerread"
)

// IncidentPins are resolved independently of the submitted plan. Change
// the incident pin on any revision, even if the visible verdict is unchanged.
// The resolver must check current authority, revocation and object ownership.
type IncidentPins struct {
	PlanSHA256, IncidentSHA256 string
}

// This profile relates a response to one historical policy evaluation. It
// never derives the target or permission to respond from the verdict.
func (pin IncidentPins) match(q Request, basis incident.ResponseBasis) (incident.AlertExplanation, error) {
	p := q.Trust.Expected
	journalKey := basis.Trust.Source.Authority.PublicKey
	if !nonzeroPin(pin.PlanSHA256) || pin.PlanSHA256 != q.Trust.PlanSHA256 ||
		!nonzeroPin(pin.IncidentSHA256) || pin.IncidentSHA256 != p.IncidentSHA256 ||
		basis.Trust.Source.Anchor.Cursor.Identity != p.Identity || basis.Selected.PolicySHA256 != p.PolicySHA256 ||
		!acceptedKey(journalKey) || bytes.Equal(journalKey, q.Trust.PublicKey) || bytes.Equal(journalKey, q.Grant.PublicKey) {
		return incident.AlertExplanation{}, ErrApproval
	}
	review, digest, err := basis.Replay()
	if err != nil || digest != pin.IncidentSHA256 || review.IncidentID != p.IncidentID {
		return incident.AlertExplanation{}, ErrApproval
	}
	// Do not infer order from an upstream sensor's observation clock. Refuse
	// declared future receipts, evaluations or checkpoints. These timestamps
	// do not independently establish a trusted publication time.
	issued := time.Unix(p.IssuedAt, 0)
	for _, stamp := range []string{review.Observation.ReceivedAt, review.EvaluatedAt, review.CheckpointAt} {
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || at.After(issued) {
			return incident.AlertExplanation{}, ErrApproval
		}
	}
	return review, nil
}

// A custody backend may refresh storage shared with a resolver. Check
// borrowed inputs on both sides so neither lookup can hide a change
// observed when the preceding callback returned.
func guardCustody(same, lookup func() bool) func() bool {
	return func() bool { return same() && lookup() && same() }
}

// Both intent admission and the later read-only check require stable
// borrowed inputs and the same publication around the authority lookups.
func watchIncident(q Request, basis incident.ResponseBasis) (Request, incident.ResponseBasis, func() bool) {
	original, source := q, basis
	q, basis, ok := freezeIncident(q, basis)
	if !ok {
		return Request{}, incident.ResponseBasis{}, nil
	}
	same := func() bool { return reflect.DeepEqual(q, original) && reflect.DeepEqual(basis, source) }
	unchanged := basis.WatchPublication()
	if unchanged == nil || !same() {
		return Request{}, incident.ResponseBasis{}, nil
	}
	return q, basis, guardCustody(same, unchanged)
}

// BeginForIncident adds an authenticated journal precondition to Begin.
// Under one exclusive lease, resolve current pins and time before and after
// replay. An incomplete read or changed grant must not create an intent.
// A successful receipt still records only a pending attempt.
func BeginForIncident(directory *os.File, q Request, basis incident.ResponseBasis, current func() (IncidentPins, time.Time, error)) (Receipt, error) {
	if current == nil {
		return Receipt{}, ErrApproval
	}
	q, basis, sameInputs := watchIncident(q, basis)
	if sameInputs == nil {
		return Receipt{}, ErrApproval
	}
	pins, start, err := current()
	if err != nil || !sameInputs() {
		return Receipt{}, ErrApproval
	}
	if _, err = q.authorize(start.Unix()); err != nil {
		return Receipt{}, ErrApproval
	}
	if _, err = pins.match(q, basis); err != nil || !sameInputs() {
		return Receipt{}, ErrApproval
	}
	latest, end, err := current()
	if err != nil || latest != pins || end.UTC().Before(start.UTC()) || !sameInputs() {
		return Receipt{}, ErrApproval
	}
	return Begin(directory, q, end.Unix())
}

// IncidentAccess is an additional disclosure grant. Only a redacted capsule
// can be used. No existing response grant implies permission to open a journal.
type IncidentAccess struct {
	ReviewAccess
	IncidentPins
}

// IncidentReview borrows authenticated, immutable inputs under a private
// review lease. Neither this request nor its trust material is a wire format.
type IncidentReview struct {
	Directory *os.File               `json:"-"`
	Reader    *peerread.Reader       `json:"-"`
	Selection Selection              `json:"-"`
	Request   Request                `json:"-"`
	Trust     capsule.Trust          `json:"-"`
	Capsule   []byte                 `json:"-"`
	Basis     incident.ResponseBasis `json:"-"`
}

// IncidentFrame is a short-lived private display. Subject is a commitment
// to the exact selected investigation row. Deliver its digest and the
// authorized scope, subject and revision through an independent channel.
type IncidentFrame struct {
	Schema, Scope, Subject string
	Revision               uint64
	At, Until              int64
	Lines                  []string
}

// Keep the signed journal pair and transaction log under the same caller-held
// lease as the in-memory evidence. Check borrowed inputs and local history
// after the final custody lookup, even when replay already released its locks.
func (r IncidentReview) freezeRead() (IncidentReview, func() bool) {
	snapshot, ok := r.frozen()
	if !ok {
		return IncidentReview{}, nil
	}
	history := watchHistory(snapshot.Directory, snapshot.Request.Trust.Expected)
	if history == nil {
		return IncidentReview{}, nil
	}
	same := func() bool { return snapshot.sameInputs(r) && history() }
	unchanged := snapshot.Basis.WatchPublication()
	if unchanged == nil || !same() {
		return IncidentReview{}, nil
	}
	return snapshot, guardCustody(same, unchanged)
}

// Read checks the historical attempt, capsule and journal together.
// The authority must revoke the grant on changes to any protected input.
// Earlier proofs without the selected incident digest remain separate.
func (r IncidentReview) Read(current func() (IncidentAccess, error)) ([]byte, error) {
	if current == nil {
		return nil, ErrProjection
	}
	snapshot, sameInputs := r.freezeRead()
	if sameInputs == nil {
		return nil, ErrProjection
	}
	a, err := current()
	if err != nil || !sameInputs() {
		return nil, ErrProjection
	}
	proof, alert, err := snapshot.verify(a, reviewChecks{sameInputs: sameInputs}, func() bool {
		last, err := current()
		return err == nil && last == a
	})
	if err != nil {
		return nil, ErrProjection
	}
	return json.Marshal(incidentFrame(proof, alert))
}

// RecoveryAccess authorizes one diagnostic. Pin the last acknowledged head
// and its redacted capsule independently. Resolve the exact proposed record
// from protected verifier evidence outside the response log.
type RecoveryAccess struct {
	IncidentAccess `json:"-"`
	Proposed       Observation `json:"-"`
}

// InspectAcknowledgement verifies the signed prefix, proposal and journal
// under one private review lease. Selection.History may be empty after a
// restart. Revoke access on any input change. Neither result advances the
// head, establishes durability or authorizes a retry.
func (r IncidentReview) InspectAcknowledgement(current func() (RecoveryAccess, error)) (AppendState, error) {
	if current == nil {
		return "", ErrProjection
	}
	snapshot, sameInputs := r.freezeRead()
	if sameInputs == nil {
		return "", ErrProjection
	}
	a, err := current()
	if err != nil || !sameInputs() {
		return "", ErrProjection
	}
	probe := appendProbe{proposed: a.Proposed}
	_, _, err = snapshot.verify(a.IncidentAccess, reviewChecks{sameInputs: sameInputs, probe: &probe}, func() bool {
		last, err := current()
		return err == nil && last == a
	})
	if err != nil {
		return "", ErrProjection
	}
	return probe.state, nil
}

// RecoveredAppendAccess authorizes a private display of the successor.
// RecoveryAccess pins the acknowledged prefix and the proposed observation.
// Obtain both successor pins independently of the disputed file and capsule.
type RecoveredAppendAccess struct {
	RecoveryAccess                    `json:"-"`
	NextHeadSHA256, NextCapsuleSHA256 string `json:"-"`
}

// ReviewRecoveredAppend requires a signed redacted capsule for each side of
// exactly one interrupted append. Keep the prefix capsule in IncidentReview.
// Any retained receipt must describe the prefix. The frame describes only
// the successor and cannot advance the protected head or authorize a retry.
func (r IncidentReview) ReviewRecoveredAppend(next []byte, current func() (RecoveredAppendAccess, error)) ([]byte, error) {
	if current == nil || len(next) == 0 || len(next) > capsule.MaxBytes {
		return nil, ErrProjection
	}
	raw := bytes.Clone(next)
	return r.reviewRecoveredAppend(raw, current, func() bool { return bytes.Equal(raw, next) })
}

// ReviewReceivedAppend borrows two independently authorized, read-only
// capsule files for the acknowledged prefix and the proposed successor.
// Leave IncidentReview.Capsule nil. Hold both files and all local evidence
// under the same immutable lease through both grant and peer checks.
func (r IncidentReview) ReviewReceivedAppend(prefix, next *os.File, current func() (RecoveredAppendAccess, error)) ([]byte, error) {
	if current == nil || r.Capsule != nil || prefix == nil || next == nil {
		return nil, ErrProjection
	}
	prior, raw, retained := watchReceived(prefix, next)
	if retained == nil {
		return nil, ErrProjection
	}
	r.Capsule = prior
	return r.reviewRecoveredAppend(raw, current, retained)
}

// Both input forms use the same signed comparison. Check custody after
// each resolver so a later lookup cannot undo an observed substitution.
func (r IncidentReview) reviewRecoveredAppend(raw []byte, current func() (RecoveredAppendAccess, error), retained func() bool) ([]byte, error) {
	snapshot, unchanged := r.freezeRead()
	if unchanged == nil || !retained() {
		return nil, ErrProjection
	}
	sameInputs := guardCustody(retained, unchanged)
	a, err := current()
	if err != nil || !sameInputs() || !nonzeroPin(a.NextHeadSHA256) || a.NextHeadSHA256 == a.HeadSHA256 ||
		!nonzeroPin(a.NextCapsuleSHA256) || fingerprint(raw) != a.NextCapsuleSHA256 {
		return nil, ErrProjection
	}
	checks := reviewChecks{
		sameInputs: sameInputs,
		probe:      &appendProbe{proposed: a.Proposed},
		successor:  &signedSuccessor{head: a.NextHeadSHA256, raw: raw},
	}
	proof, alert, err := snapshot.verify(a.IncidentAccess, checks, func() bool {
		last, err := current()
		return err == nil && last == a
	})
	if err != nil {
		return nil, ErrProjection
	}
	return json.Marshal(incidentFrame(proof, alert))
}

func (r IncidentReview) separateJournalSigner() bool {
	key := r.Basis.Trust.Source.Authority.PublicKey
	return !bytes.Equal(key, r.Trust.Root) && !bytes.Equal(key, r.Trust.Snapshot.Signer)
}

func (r IncidentReview) verify(a IncidentAccess, checks reviewChecks, unchanged func() bool) (responseProof, incident.AlertExplanation, error) {
	if a.Disclosure != RedactedOnly || !r.separateJournalSigner() ||
		a.PlanSHA256 != r.Request.Trust.PlanSHA256 || a.IncidentSHA256 != r.Request.Trust.Expected.IncidentSHA256 {
		return responseProof{}, incident.AlertExplanation{}, ErrProjection
	}
	var alert incident.AlertExplanation
	checks.replay = func(receipt Receipt) bool {
		if receipt.PlanDigest() != a.PlanSHA256 {
			return false
		}
		explanation, err := a.IncidentPins.match(r.Request, r.Basis)
		if err != nil || !checks.sameInputs() {
			return false
		}
		alert = explanation
		return unchanged() && checks.sameInputs()
	}
	proof, err := reviewProof(r.Directory, r.Reader, r.Selection, a.ReviewAccess, r.Request, r.Trust, r.Capsule, checks)
	if err != nil || proof.Complete {
		return responseProof{}, incident.AlertExplanation{}, ErrProjection
	}
	return proof, alert, nil
}

func displayField(f v5.Field) string {
	if f.State == v5.Present {
		return f.Value
	}
	if f.Value == "" {
		return f.State
	}
	return f.State + "/" + f.Value
}

// Offline comparison and the two private display adapters must explain
// the same selected decision and preserve the same coverage limitations.
func incidentExplanation(a incident.AlertExplanation) []string {
	return []string{
		"Journal sequence " + a.Observation.Sequence + " / Clock " + a.Observation.ClockQuality,
		"Receipt UTC " + a.Observation.ReceivedAt,
		"Evaluation UTC " + a.EvaluatedAt,
		"Decision " + displayField(a.Verdict) + " / Severity " + displayField(a.DecisionSeverity),
		fmt.Sprintf("Evaluations %d / Unbound %d / Missing claims %d", a.Evaluations, a.Unbound, a.MissingClaims),
		fmt.Sprintf("Sources missing %d / Contradictions %d / Degraded %t", a.MissingSources, a.Contradicting, a.Degraded),
	}
}

func incidentFrame(p responseProof, a incident.AlertExplanation) IncidentFrame {
	subject := fingerprint([]byte(strings.Join([]string{"syswarden.response-subject.v1", p.Scope, p.Cluster, p.Node, p.Epoch, p.Incident,
		p.Action, p.Attempt, p.Head, p.History, strconv.FormatInt(p.EffectUntil, 10)}, "\x00")))
	return IncidentFrame{Schema: "syswarden.response-incident.v1", Scope: p.Scope, Subject: subject, Revision: p.Revision, At: p.At, Until: p.Until,
		Lines: append(incidentExplanation(a),
			"Playbook "+p.Kind,
			"History "+p.History+" / Observation "+p.Observation+" / Rollback "+p.Rollback,
			"Redacted evidence / Completeness unknown / Current protection unverified",
		)}
}
