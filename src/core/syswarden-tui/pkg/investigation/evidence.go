package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// The private sidecar is independent of the investigation v1 wire format.
type responseProof struct {
	Schema, Scope                                                                               string
	Revision                                                                                    uint64
	At, Until                                                                                   int64
	Cluster, Node, Epoch, Incident, Action, Attempt, Head, History, Kind, Observation, Rollback string
	ApprovalUntil, EffectUntil                                                                  int64
	Complete                                                                                    bool
}

func (p responseProof) valid(f frame, r row, at int64) bool {
	// Scope, head, identifiers and history have already passed frame validation.
	if p.Schema != "syswarden.response-review.v1" || p.Scope != f.Scope || p.Revision != f.Revision ||
		p.Cluster != r.Cluster || p.Node != r.Node || p.Epoch != r.Epoch || p.Incident != r.Incident ||
		p.Action != r.Action || p.Attempt != r.Attempt || p.Head != r.Head || p.History != r.History ||
		p.EffectUntil != r.EffectUntil || !validEvidenceWindow(f, p.At, p.Until, at) ||
		p.ApprovalUntil <= 0 || p.ApprovalUntil > lastSecond {
		return false
	}
	switch p.Kind {
	case "temporary_network_block", "temporary_outbound_isolation":
		if p.EffectUntil < p.ApprovalUntil {
			return false
		}
	case "artifact_quarantine":
		if p.EffectUntil != 0 {
			return false
		}
	default:
		return false
	}
	if p.History == "pending" {
		if p.Observation != "missing" {
			return false
		}
	} else if p.Observation != "present" && p.Observation != "redacted" {
		return false
	}
	complete := p.Observation == "present" && (p.Rollback == "present" || p.Rollback == "not_applicable")
	if p.Complete != complete {
		return false
	}
	switch p.History {
	case "rolled_back":
		return p.EffectUntil > 0 && p.Rollback == p.Observation
	case "partial", "failed":
		return p.Rollback == "not_applicable" || p.EffectUntil > 0 && p.Rollback == "missing"
	case "expired":
		return p.EffectUntil > 0 && p.At >= p.EffectUntil && p.Rollback == "not_applicable"
	case "pending", "applied", "verified":
		return p.Rollback == "not_applicable"
	default:
		return false
	}
}

func validEvidenceWindow(f frame, issued, until, at int64) bool {
	return issued >= f.At && issued <= at && at-f.At < maxAge &&
		until > at && until <= issued+maxAge && until <= lastSecond
}

// Each delivery replaces the prior evidence, including on failure.
func (v *View) evidenceUntil() int64 {
	return max(v.proof.Until, v.response.Until)
}

func (v *View) clearEvidence() {
	v.proof = responseProof{}
	v.response = responseFrame{}
	v.showEvidence = false
}

// AttachEvidence requires an independently authorized digest for this delivery.
// Only an open detail can receive evidence. A failed read clears prior evidence
// without granting access to a new selection or extending the frame lifetime.
func (v *View) AttachEvidence(raw []byte, expected [32]byte, now time.Time) error {
	var p responseProof
	if err := v.decodeEvidence(raw, expected, now, &p); err != nil {
		return err
	}
	v.proof = p
	return nil
}

type evidenceAttachment interface {
	valid(frame, row, int64) bool
}

func (v *View) decodeEvidence(raw []byte, expected [32]byte, now time.Time, p evidenceAttachment) error {
	v.clearEvidence()
	at := now.Unix()
	v.advance(now)
	f := v.snapshot
	if !v.detail || v.paused || f.Revision != v.revision || len(f.Rows) == 0 || f.Rows[v.index].History == "" ||
		len(raw) == 0 || len(raw) > 2048 || expected == [32]byte{} || sha256.Sum256(raw) != expected ||
		json.Unmarshal(raw, p) != nil || !p.valid(f, f.Rows[v.index], at) {
		return ErrFrame
	}
	encoded, err := json.Marshal(p)
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrFrame
	}
	return nil
}

// Keep evidence availability distinct from the historical outcome and any
// current protection. Both deadlines are reassessed on every render.
func (p responseProof) panel(at, frameAt int64) []string {
	utc := func(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) }
	coverage := "incomplete"
	if p.Complete {
		coverage = "complete"
	}
	approval := "Approval deadline: "
	if at >= p.ApprovalUntil {
		approval = "Approval expired: "
	}
	return []string{
		"Historical response evidence | History: " + p.History,
		"Kind: " + p.Kind,
		"Observation: " + p.Observation + " | Rollback: " + p.Rollback,
		"Evidence availability: " + coverage,
		approval + utc(p.ApprovalUntil),
		effectDeadline(p.EffectUntil, at),
		"Review expires: " + utc(min(p.Until, frameAt+maxAge)),
	}
}
