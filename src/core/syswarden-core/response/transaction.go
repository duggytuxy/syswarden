// Package response records decisions and independently observed outcomes.
// It has no host actuator. A receipt can never be used to retry a mutation.
package response

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

var (
	ErrApproval   = errors.New("response approval or preconditions refused")
	ErrTransition = errors.New("response observation conflicts with the attempt")
	ErrHistory    = errors.New("response history requires independent reconciliation")
)

var principal = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

func fingerprint(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func acceptedKey(key ed25519.PublicKey) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	// Never treat a missing key or the neutral element as an enrolled signer.
	var empty, identity [ed25519.PublicKeySize]byte
	identity[0] = 1
	k := [ed25519.PublicKeySize]byte(key)
	return k != empty && k != identity
}

func nonzeroPin(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s && [sha256.Size]byte(b) != [sha256.Size]byte{}
}

// Approval is a separate human signature over the exact preview. The action,
// attempt, expected effects, owner and compensation are in the signed plan.
type Approval struct {
	PlanSHA256 string
	ApproverID string
	ExecutorID string
	Generation uint64
	ApprovedAt int64
	MFAAt      int64
}

func (a Approval) Message() ([]byte, error) {
	if !nonzeroPin(a.PlanSHA256) || !principal.MatchString(a.ApproverID) || !principal.MatchString(a.ExecutorID) ||
		a.ApproverID == a.ExecutorID || a.Generation == 0 || !recent(a.ApprovedAt, a.MFAAt) {
		return nil, ErrApproval
	}
	body, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	msg := binary.BigEndian.AppendUint64([]byte("syswarden.response-approval.v1\x00"), uint64(len(body)))
	sum := sha256.Sum256(body)
	return append(append(msg, body...), sum[:]...), nil
}

// Grant comes from an independently authenticated, current role and key
// registry. The principal identifiers must already be resolved across aliases.
type Grant struct {
	ApproverID, ExecutorID string
	Generation             uint64
	PublicKey              ed25519.PublicKey
	ValidFrom, ValidUntil  int64
	Enabled, Revoked       bool
}

// Inspection describes independent, current inputs collected under the
// caller's exclusive operation lease. PlanSHA256 pins the complete preview.
type Inspection struct {
	PlanSHA256, StateSHA256, PreconditionsSHA256, OwnershipSHA256 string
	ExecutorID                                                    string
	ObservedAt, ExecutorMFAAt                                     int64
	AccessPreserved, LocalExpiryArmed                             bool
}

type Request struct {
	Document, PlanSignature []byte
	Trust                   PlanTrust
	Approval                Approval
	ApprovalSignature       []byte
	Grant                   Grant
	Inspection              Inspection
}

func recent(now, then int64) bool {
	return then > 0 && now <= maxPlanTime && now >= then && now-then < 300
}

func (r Request) authorize(now int64) (Receipt, error) {
	p, err := VerifyPlan(r.Document, r.PlanSignature, r.Trust, now)
	if err != nil {
		return Receipt{}, ErrApproval
	}
	a, g, i := r.Approval, r.Grant, r.Inspection
	message, err := a.Message()
	if err != nil || len(r.ApprovalSignature) != ed25519.SignatureSize || !g.Enabled || g.Revoked || g.Generation != a.Generation || g.ValidFrom <= 0 ||
		a.ApprovedAt < g.ValidFrom || now >= g.ValidUntil || a.ApprovedAt < p.IssuedAt || !recent(now, a.ApprovedAt) ||
		a.ApproverID != g.ApproverID || a.ApproverID == p.InitiatorID || a.ExecutorID != g.ExecutorID ||
		!acceptedKey(g.PublicKey) || g.PublicKey.Equal(r.Trust.PublicKey) ||
		!ed25519.Verify(g.PublicKey, message, r.ApprovalSignature) || a.PlanSHA256 != fingerprint(r.Document) ||
		i.PlanSHA256 != a.PlanSHA256 || i.StateSHA256 != p.BeforeSHA256 || i.PreconditionsSHA256 != p.PreconditionsSHA256 ||
		i.OwnershipSHA256 != p.OwnershipSHA256 || !i.AccessPreserved || i.ObservedAt != now ||
		i.ExecutorID != g.ExecutorID || !recent(now, i.ExecutorMFAAt) || (p.Kind != Quarantine && !i.LocalExpiryArmed) {
		return Receipt{}, ErrApproval
	}
	return Receipt{deadline: min(p.ExpiresAt, g.ValidUntil, a.ApprovedAt+300), plan: p, planHash: a.PlanSHA256, approvalHash: fingerprint(append(message, r.ApprovalSignature...))}, nil
}

type Event string

const (
	started         Event = "intent"
	Applied         Event = "applied"
	Verified        Event = "verified"
	Expired         Event = "expired"
	Failed          Event = "failed"
	Partial         Event = "partial"
	RollbackStarted Event = "rollback_intent"
	RolledBack      Event = "rolled_back"
)

// Observation must come from an authenticated verifier for this exact
// attempt. A failed operation may have effects. Never infer absence from it.
type Observation struct {
	ApprovalUntil               int64 // Reserved for the initial durable intent.
	Event                       Event
	At                          int64
	PlanSHA256, PreviousSHA256  string
	StateSHA256, EvidenceSHA256 string
	OwnershipSHA256             string
	AccessPreserved             bool
}

// Receipt exposes immutable historical facts, never current enforcement.
type Receipt struct {
	intentAt, deadline           int64
	plan                         Plan
	planHash, approvalHash, head string
	phase                        Event
	at                           int64
	observed, rollback           Observation
	reviewOnly                   bool
}

func (r Receipt) Head() string           { return r.head }
func (r Receipt) ApprovalDigest() string { return r.approvalHash }
func (r Receipt) PlanDigest() string     { return r.planHash }
func (r Receipt) State() string {
	switch r.phase {
	case started:
		return "pending"
	case RollbackStarted:
		return "partial"
	default:
		return string(r.phase)
	}
}

func (r Receipt) step(o Observation) (Receipt, error) {
	p := r.plan
	if o.PlanSHA256 != r.planHash || o.PreviousSHA256 != r.head || o.At < r.at || o.At <= 0 || o.At > maxPlanTime ||
		!nonzeroPin(o.EvidenceSHA256) || !nonzeroPin(o.StateSHA256) {
		return Receipt{}, ErrTransition
	}
	safe := o.AccessPreserved && o.OwnershipSHA256 == p.OwnershipSHA256
	matched := safe && o.StateSHA256 == p.AfterSHA256
	expired := p.EffectExpiresAt != 0 && o.At >= p.EffectExpiresAt
	if o.Event != started && o.ApprovalUntil != 0 {
		return Receipt{}, ErrTransition
	}
	switch o.Event {
	case started:
		if o.ApprovalUntil <= o.At || o.ApprovalUntil > min(p.ExpiresAt, o.At+300) || r.phase != "" || r.head != "" || o.At < p.IssuedAt || o.At >= p.ExpiresAt || expired || !safe ||
			o.StateSHA256 != p.BeforeSHA256 || o.EvidenceSHA256 != r.approvalHash {
			return Receipt{}, ErrTransition
		}
		r.intentAt, r.deadline = o.At, o.ApprovalUntil
	case Applied:
		if r.phase != started || !matched || expired || o.At >= r.deadline {
			return Receipt{}, ErrTransition
		}
		r.observed = o
	case Verified:
		if r.phase != Applied || !matched || expired || o.EvidenceSHA256 == r.observed.EvidenceSHA256 {
			return Receipt{}, ErrTransition
		}
		r.observed = o
	case Expired:
		if !expired || (r.phase != Verified && r.phase != Applied && r.phase != started) {
			return Receipt{}, ErrTransition
		}
		// Expiry is a deadline. Record the observed state separately from any cleanup claim.
		r.observed = o
	case RollbackStarted:
		// Restoring a quarantined object needs a separate reviewed plan.
		if p.Kind == Quarantine || !matched || (r.phase != Verified && r.phase != Applied && r.phase != Expired && r.phase != Partial) {
			return Receipt{}, ErrTransition
		}
		r.rollback = o
	case RolledBack:
		if r.phase != RollbackStarted || !safe || o.StateSHA256 != p.BeforeSHA256 ||
			o.EvidenceSHA256 == r.rollback.EvidenceSHA256 {
			return Receipt{}, ErrTransition
		}
		r.rollback = o
	case Partial, Failed:
		if r.phase != started && r.phase != Applied && r.phase != RollbackStarted {
			return Receipt{}, ErrTransition
		}
		if r.phase == RollbackStarted {
			if o.Event == Partial {
				return Receipt{}, ErrTransition
			}
			r.rollback = o
		} else {
			r.observed = o
		}
	default:
		return Receipt{}, ErrTransition
	}
	r.phase = o.Event
	r.at = o.At
	return r, nil
}
