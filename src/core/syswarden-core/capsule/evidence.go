// Package capsule signs and verifies a bounded projection of historical response
// evidence. It has no authority over a node, action, export or evidence store.
package capsule

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"

	v5 "syswarden-core/contracts/v5"
)

var ErrEvidence = errors.New("invalid response evidence projection")

// Status is mandatory. NotApplicable is exclusive to unattempted rollback.
type Status byte

const (
	Present       Status = 1
	Missing       Status = 2
	Redacted      Status = 3
	NotApplicable Status = 4
)

// Observation binds the actual state and evidence together. A withheld or
// missing observation may not carry either commitment.
type Observation struct {
	Status                      Status
	StateSHA256, EvidenceSHA256 string
}

// Evidence is a local input, never a wire document. ExpiresAt is the approval
// deadline. EffectExpiresAt is zero for an effect without a separate deadline.
// Before and After are plan pins, independent of actual observations.
type Evidence struct {
	Identity                                  v5.NodeIdentity
	Scope                                     v5.ControlScope
	ActionID, AttemptID, IncidentID           string
	IncidentSHA256, InputSHA256               string
	PolicySHA256, CatalogSHA256               string
	PlanSHA256, ApprovalSHA256                string
	BeforeSHA256, AfterSHA256, RollbackSHA256 string
	ExpiresAt, EffectExpiresAt                int64
	State                                     string
	Observation, RollbackResult               Observation
}

// Never serialize the local projection, even for a redacted transfer.
// Only the signed manifest commits to these inputs without copying them.
func (Evidence) MarshalJSON() ([]byte, error)    { return nil, ErrEvidence }
func (Observation) MarshalJSON() ([]byte, error) { return nil, ErrEvidence }

func validDigest(s string) bool {
	if len(s) != 64 || s == strings.Repeat("0", 64) {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validID(s string) bool {
	if len(s) == 0 || len(s) > v5.MaxIdentifierBytes {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || strings.ContainsRune("._:-", c)) {
			return false
		}
	}
	return true
}

func (o Observation) valid() bool {
	switch o.Status {
	case Present:
		return validDigest(o.StateSHA256) && validDigest(o.EvidenceSHA256)
	case Missing, Redacted, NotApplicable:
		return o.StateSHA256 == "" && o.EvidenceSHA256 == ""
	}
	return false
}

func (e Evidence) pins() [9]string {
	return [9]string{e.IncidentSHA256, e.InputSHA256, e.PolicySHA256, e.CatalogSHA256,
		e.PlanSHA256, e.ApprovalSHA256, e.BeforeSHA256, e.AfterSHA256, e.RollbackSHA256}
}

// A verifier record must be independent of the state it measures and
// the attempt's other commitments, including any earlier observation.
func (e Evidence) independent(o Observation) bool {
	if o.Status != Present {
		return true
	}
	if o.EvidenceSHA256 == o.StateSHA256 || o.EvidenceSHA256 == e.Scope.TargetSHA256 {
		return false
	}
	for _, pin := range e.pins() {
		if o.EvidenceSHA256 == pin {
			return false
		}
	}
	return true
}

// Validate checks the projection only. Producers must resolve the plan, input
// history, approval, observation lineage and disclosure policy independently.
func (e Evidence) Validate() error {
	if e.Identity.Validate() != nil || e.Scope.Validate() != nil || !validDigest(e.Scope.TargetSHA256) ||
		!validID(e.ActionID) || !validID(e.AttemptID) || !validID(e.IncidentID) ||
		!validTime(e.ExpiresAt) ||
		(e.EffectExpiresAt != 0 && (e.EffectExpiresAt < e.ExpiresAt || !validTime(e.EffectExpiresAt))) {
		return ErrEvidence
	}
	for _, pin := range e.pins() {
		if !validDigest(pin) {
			return ErrEvidence
		}
	}
	o, r := e.Observation, e.RollbackResult
	if e.BeforeSHA256 == e.AfterSHA256 || !o.valid() || o.Status == NotApplicable || !r.valid() ||
		!e.independent(o) || !e.independent(r) ||
		(r.Status == Present && (r.EvidenceSHA256 == o.EvidenceSHA256 || r.EvidenceSHA256 == o.StateSHA256)) ||
		(r.Status != NotApplicable && (e.EffectExpiresAt == 0 ||
			(e.State != "partial" && e.State != "failed" && e.State != "rolled_back"))) ||
		((r.Status == Present || r.Status == Redacted) && e.State != "rolled_back") {
		return ErrEvidence
	}
	switch e.State {
	case "pending":
		if o.Status != Missing {
			return ErrEvidence
		}
	case "expired":
		if e.EffectExpiresAt == 0 {
			return ErrEvidence
		}
	case "partial", "failed":
		// Neither the presence nor the absence of an effect can be inferred.
	case "applied", "verified":
		if o.Status != Redacted && (o.Status != Present || o.StateSHA256 != e.AfterSHA256) {
			return ErrEvidence
		}
	case "rolled_back":
		if r.Status != Redacted && (r.Status != Present || r.StateSHA256 != e.BeforeSHA256) {
			return ErrEvidence
		}
	default:
		return ErrEvidence
	}
	return nil
}

// Redact checks the private projection before removing observation pairs.
// Start with the original observations so a withheld value cannot hide
// invalid evidence. Missing and inapplicable observations stay distinct.
// The returned local projection still requires separate export approval.
func (e Evidence) Redact() (Evidence, error) {
	if e.Observation.Status == Redacted || e.RollbackResult.Status == Redacted || e.Validate() != nil {
		return Evidence{}, ErrEvidence
	}
	if e.Observation.Status == Present {
		e.Observation = Observation{Status: Redacted}
	}
	if e.RollbackResult.Status == Present {
		e.RollbackResult = Observation{Status: Redacted}
	}
	return e, nil
}

// The ordered tuple is length delimited even when every member is an ID.
// No local identifier or user-supplied digest is copied to the wire.
func commitment(fields ...string) []byte {
	var b []byte
	for _, field := range fields {
		b = binary.BigEndian.AppendUint64(b, uint64(len(field)))
		b = append(b, field...)
	}
	h := sha256.Sum256(b)
	return h[:]
}

func scopeDigest(i v5.NodeIdentity, s v5.ControlScope) []byte {
	return commitment(i.ClusterID, i.NodeID, i.Epoch, s.ControlID, s.TargetRef, s.TargetSHA256, s.OwnerID)
}

func (e Evidence) appendTo(b []byte) []byte {
	b = append(b, commitment(e.IncidentID, e.ActionID, e.AttemptID, e.State)...)
	b = appendSeconds(b, e.ExpiresAt)
	b = appendSeconds(b, e.EffectExpiresAt)
	for _, pin := range e.pins() {
		b = append(b, commitment(pin)...)
	}
	for _, o := range [...]Observation{e.Observation, e.RollbackResult} {
		b = append(b, byte(o.Status))
		if o.Status == Present {
			b = append(b, commitment(o.StateSHA256, o.EvidenceSHA256)...)
		}
	}
	return b
}
