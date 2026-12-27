package v5

import (
	"crypto/sha256"
	"errors"
	"time"
)

// BlockRecords keeps the original four contracts separate. A report of a
// successful attempt does not extend the lifetime of a verifier observation.
type BlockRecords struct {
	Event    Event           `json:"-"`
	Decision PolicyDecision  `json:"-"`
	Outcome  ActionOutcome   `json:"-"`
	Control  ControlSnapshot `json:"-"`
}

// BlockPins bind one private, independently authorized disclosure. A digest
// alone is neither a grant nor proof that a report is true.
type BlockPins struct {
	Event, Decision, Outcome, Control [sha256.Size]byte
}

var ErrBlockReview = errors.New("block review is unavailable")

// Pins uses canonical validated records. Resolve the expected pins separately
// from authenticated storage, never by hashing the request being checked.
func (r BlockRecords) Pins() (BlockPins, error) {
	e, err := EncodeEvent(r.Event)
	if err != nil {
		return BlockPins{}, ErrBlockReview
	}
	d, err := EncodePolicyDecision(r.Decision)
	if err != nil {
		return BlockPins{}, ErrBlockReview
	}
	a, err := EncodeActionOutcome(r.Outcome)
	if err != nil {
		return BlockPins{}, ErrBlockReview
	}
	c, err := EncodeControlSnapshot(r.Control)
	if err != nil {
		return BlockPins{}, ErrBlockReview
	}
	return BlockPins{sha256.Sum256(e), sha256.Sum256(d), sha256.Sum256(a), sha256.Sum256(c)}, nil
}

// BlockSelection must come from an authorized resolution of a source IP
// block plan and its exact control target. The resolver authenticates the
// verifier and checks the referenced evidence and ownership independently.
type BlockSelection struct {
	Pins                                         BlockPins         `json:"-"`
	Attempt                                      ActionReadContext `json:"-"`
	Address, PolicyRef, PolicySHA256, ObserverID string            `json:"-"`
	MaxAge                                       time.Duration     `json:"-"`
	// Whole UTC seconds from the approved attempt. Zero supplies no
	// deadline. Never copy a verifier's reported expiry into this field.
	AttemptUntil int64 `json:"-"`
}

// Validate checks a selection before fetching private records. The caller
// must still authenticate the selection and authorize all four reads.
func (s BlockSelection) Validate() error {
	subject := Subject{Kind: "ip", Address: Field{State: Present, Value: s.Address}}
	if s.AttemptUntil < 0 || s.AttemptUntil > 253402300799 ||
		s.MaxAge <= 0 || s.MaxAge > MaxSnapshotLifetime || s.Attempt.validate() != nil ||
		subject.validate() != nil || !identifier(s.PolicyRef) || !identifier(s.ObserverID) {
		return ErrBlockReview
	}
	// Historical schemas accept a well-formed digest. A private selection
	// also requires a resolved policy, plan and target before record lookup.
	if !triageDigest(s.PolicySHA256) || !triageDigest(s.Attempt.PlanSHA256) || !triageDigest(s.Attempt.ExpectedScope.TargetSHA256) {
		return ErrBlockReview
	}
	for _, pin := range [][sha256.Size]byte{s.Pins.Event, s.Pins.Decision, s.Pins.Outcome, s.Pins.Control} {
		if pin == [sha256.Size]byte{} {
			return ErrBlockReview
		}
	}
	return nil
}

// BlockEvidenceLimits identifies every constraint at the earliest deadline.
// An unverified observation has no deadline and no limiting constraints.
type BlockEvidenceLimits struct {
	Age, Report, Effect, Attempt bool
}

// BlockReview is for a private single-address detail view. EvidenceUntil is
// exclusive. It limits a current reading, not the lifetime of the block.
// CollectedAt belongs to the verifier report, separate from peer contact.
type BlockReview struct {
	Address, Layer, Reason, Outcome, RecordedAt      string              `json:"-"`
	Current, ObservedAt, CollectedAt, ExpiresAt, Gap string              `json:"-"`
	EvidenceUntil                                    time.Time           `json:"-"`
	AttemptDeadline                                  time.Time           `json:"-"`
	ExpiryRelation                                   string              `json:"-"`
	Limits                                           BlockEvidenceLimits `json:"-"`
}

func (r BlockRecords) matches(s BlockSelection) bool {
	pins, err := r.Pins()
	if err != nil || pins != s.Pins || s.Validate() != nil {
		return false
	}
	e, d, a, c := r.Event, r.Decision, r.Outcome, r.Control
	present := func(v string) Field { return Field{State: Present, Value: v} }
	if e.Provenance.Format != "native" || e.ObservationCode != present("connection_observed") ||
		e.Subject.Kind != "ip" || e.Subject.Address != present(s.Address) ||
		e.ActionRef != present(a.ActionID) || e.ControlRef != present(c.Scope.ControlID) ||
		e.PolicyRef != present(s.PolicyRef) || d.Verdict != present("block") ||
		c.Identity != s.Attempt.ExpectedIdentity || c.Scope != s.Attempt.ExpectedScope ||
		c.ObserverID != s.ObserverID || c.ActionRef != present(a.OutcomeID) {
		return false
	}
	decision := DecisionReadContext{EventIdentity: s.Attempt.ExpectedIdentity, Event: e, PolicyRef: s.PolicyRef, PolicySHA256: s.PolicySHA256}
	return CheckPolicyDecisionBinding(d, decision) == nil && CheckActionOutcomeBinding(a, s.Attempt) == nil
}

// ReviewBlock never treats an expired observation as evidence of removal.
// Only a fresh positive absence report establishes absence for this owner.
func ReviewBlock(records BlockRecords, selection BlockSelection, now time.Time) (BlockReview, error) {
	now = now.UTC()
	if !timestamp(now.Format(time.RFC3339Nano)) || !records.matches(selection) {
		return BlockReview{}, ErrBlockReview
	}
	e, d, a, c := records.Event, records.Decision, records.Outcome, records.Control
	action, _ := time.Parse(time.RFC3339Nano, a.RecordedAt)
	var deadline time.Time
	if selection.AttemptUntil != 0 {
		deadline = time.Unix(selection.AttemptUntil, 0).UTC()
	}
	if a.State == "expired" && (deadline.IsZero() || action.Before(deadline)) {
		return BlockReview{}, ErrBlockReview
	}
	result := BlockReview{Address: selection.Address, Reason: d.ReasonCode.Value, Layer: e.Layer.State,
		RecordedAt: a.RecordedAt, Outcome: a.State, Current: "unverified"}
	if e.Layer.State == Present {
		result.Layer = e.Layer.Value
	}
	ctx := ControlReadContext{ExpectedIdentity: selection.Attempt.ExpectedIdentity,
		ExpectedScope: selection.Attempt.ExpectedScope, Now: now, MaxAge: selection.MaxAge}
	if err := CheckCurrentControlSnapshot(c, ctx); err != nil {
		if errors.Is(err, ErrControlNotCurrent) {
			result.Gap = c.verificationGap(ctx)
			return result, nil
		}
		return BlockReview{}, ErrBlockReview
	}
	// This detail associates the observation with a specific recorded attempt.
	// Never present a pre-attempt control check as a post-attempt observation.
	observed, _ := time.Parse(time.RFC3339Nano, c.ObservedAt.Value)
	decision, _ := time.Parse(time.RFC3339Nano, d.EvaluatedAt)
	received, _ := time.Parse(time.RFC3339Nano, e.ReceivedAt)
	if a.ClockQuality != "synchronized" || d.ClockQuality != "synchronized" ||
		observed.Before(action) || action.Before(decision) || decision.Before(received) {
		result.Gap = "chronology"
		return result, nil
	}
	report, _ := time.Parse(time.RFC3339Nano, c.ValidUntil)
	age := observed.Add(selection.MaxAge)
	until := report
	if age.Before(until) {
		until = age
	}
	// A sample taken before the attempt deadline cannot confirm presence
	// or absence after it. A new measurement can show either state.
	if observed.Before(deadline) {
		if !now.Before(deadline) {
			result.Gap = "attempt_elapsed"
			return result, nil
		}
		if deadline.Before(until) {
			until = deadline
		}
	}
	var expiry time.Time
	if c.EffectExpiresAt.State == Present {
		result.ExpiresAt = c.EffectExpiresAt.Value
		expiry, _ = time.Parse(time.RFC3339Nano, result.ExpiresAt)
		if expiry.Before(until) {
			until = expiry
		}
	}
	result.AttemptDeadline = deadline
	result.ExpiryRelation = blockExpiryRelation(c.State.Value, deadline, expiry)
	result.Limits = BlockEvidenceLimits{Age: age.Equal(until), Report: report.Equal(until), Effect: expiry.Equal(until), Attempt: deadline.Equal(until)}
	result.Current, result.ObservedAt, result.CollectedAt = c.State.Value, c.ObservedAt.Value, c.CollectedAt
	result.EvidenceUntil = until
	return result, nil
}

// Compare exact UTC times before rounding any display intervals.
func blockExpiryRelation(state string, deadline, expiry time.Time) string {
	switch {
	case deadline.IsZero():
		return "no_deadline"
	case state == "absent":
		return "absent"
	case expiry.IsZero():
		return "no_expiry"
	case expiry.Before(deadline):
		return "earlier"
	case expiry.After(deadline):
		return "later"
	default:
		return "aligned"
	}
}

// CheckExpiry checks the comparison on a private ReviewBlock result and
// returns the reported expiry and its distance from the attempt deadline.
// Use the distance only when both instants are present. Sub saturates
// beyond the duration range. Keep the UTC times for precision and never
// use the distance to renew access or evidence.
func (r BlockReview) CheckExpiry() (expiry time.Time, distance time.Duration, err error) {
	deadline := r.AttemptDeadline
	if r.Gap != "" || r.EvidenceUntil.IsZero() || r.Current != "effective" && r.Current != "absent" ||
		!deadline.IsZero() && (deadline.Location() != time.UTC || deadline.Unix() <= 0 || deadline.Year() > 9999 || deadline.Nanosecond() != 0) {
		return time.Time{}, 0, ErrBlockReview
	}
	if r.ExpiresAt != "" {
		expiry, err = time.Parse(time.RFC3339Nano, r.ExpiresAt)
		if err != nil || expiry.UTC().Format(time.RFC3339Nano) != r.ExpiresAt || r.Current != "effective" ||
			expiry.Before(r.EvidenceUntil) {
			return time.Time{}, 0, ErrBlockReview
		}
	}
	if r.ExpiryRelation != blockExpiryRelation(r.Current, deadline, expiry) ||
		r.Limits.Effect != expiry.Equal(r.EvidenceUntil) || r.Limits.Attempt != deadline.Equal(r.EvidenceUntil) {
		return time.Time{}, 0, ErrBlockReview
	}
	switch r.ExpiryRelation {
	case "earlier":
		distance = deadline.Sub(expiry)
	case "later":
		distance = expiry.Sub(deadline)
	}
	return expiry, distance, nil
}
