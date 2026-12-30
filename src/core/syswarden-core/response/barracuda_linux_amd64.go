package response

import (
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/internal/barracuda"
	"syswarden-core/utils"
)

// BarracudaReview contains private, independently resolved inputs for one
// offline preview. Refresh the lock, target exclusions and coverage on every
// review. No sender, permissions or kernel outcomes are derived from logs.
type BarracudaReview struct {
	History       barracuda.History
	Event         v5.IncidentRecordReference
	Lock          barracuda.Lock
	MaxTTLSeconds int
	Targets       utils.FirewallTargetPolicy
	Coverage      barracuda.Coverage
}

// PreviewBlock compares an independently signed temporary block with the
// selected journal record and the shorter of the lock and policy deadlines.
// There is no conversion from this comparison to an approved transaction.
func (r BarracudaReview) PreviewBlock(document, signature []byte, trust PlanTrust, now time.Time) (Preview, error) {
	p, err := VerifyPlan(document, signature, trust, now.Unix())
	if err != nil || p.Kind != Block || p.Scope.OwnerID != "barracuda" || r.History.UsesJournalKey(trust.PublicKey) {
		return Preview{}, ErrUntrustedPlan
	}
	link, err := incident.ReviewBarracudaLock(r.History, r.Event, r.Lock)
	if err != nil || link.IncidentID != p.IncidentID || link.RevisionSHA256 != p.IncidentSHA256 || link.Record.Identity != p.Identity ||
		p.Address != r.Lock.Client.String() || link.Record.RecordedAt.After(time.Unix(p.IssuedAt, 0)) {
		return Preview{}, ErrUntrustedPlan
	}
	window, err := link.Record.Match.Review(now, r.MaxTTLSeconds, r.Targets, r.Coverage)
	expires := time.Unix(p.EffectExpiresAt, 0)
	if err != nil || window.AlreadyCovered || expires.After(window.Deadline) || expires.Sub(now) < time.Second {
		return Preview{}, ErrUntrustedPlan
	}
	return PreviewPlan(p)
}
