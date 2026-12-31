package response

import (
	"bytes"
	"crypto/ed25519"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/barracuda"
	"syswarden-core/utils"
)

// BarracudaInspection must come from an independent current authority.
// A lock indication in an export cannot set Active. Recheck revocation,
// target exclusions and complete effective coverage at each lookup.
type BarracudaInspection struct {
	Active        bool                       `json:"-"`
	Lock          barracuda.Lock             `json:"-"`
	Event         v5.IncidentRecordReference `json:"-"`
	MaxTTLSeconds int                        `json:"-"`
	Targets       utils.FirewallTargetPolicy `json:"-"`
	Coverage      barracuda.Coverage         `json:"-"`
	Trust         PlanTrust                  `json:"-"`
}

func (c BarracudaInspection) preview(index barracuda.ReplayIndex, doc, sig []byte, at time.Time) (Preview, error) {
	if !c.Active || len(c.Trust.PublicKey) != ed25519.PublicKeySize {
		return Preview{}, ErrUntrustedPlan
	}
	origin, err := index.FirstHistory(c.Lock, c.Trust.PublicKey, at)
	if err != nil {
		return Preview{}, ErrUntrustedPlan
	}
	review := BarracudaReview{History: origin, Event: c.Event, Lock: c.Lock, MaxTTLSeconds: c.MaxTTLSeconds, Targets: c.Targets, Coverage: c.Coverage}
	return review.PreviewBlock(doc, sig, c.Trust, at)
}

// PreviewReplayedBlock requires two fresh inspections under a single
// caller-held lease. Both must select the first signed receipt. A later
// retransmission or a new signer cannot replace that evidence. The result
// is a private preview and cannot start or resume an operation.
func PreviewReplayedBlock(index barracuda.ReplayIndex, document, signature []byte, current func() (BarracudaInspection, time.Time, error)) (Preview, error) {
	if current == nil || len(document) == 0 || len(document) > MaxPlanBytes || len(signature) != ed25519.SignatureSize {
		return Preview{}, ErrUntrustedPlan
	}
	doc, sig := bytes.Clone(document), bytes.Clone(signature)
	first, start, err := current()
	if err != nil || len(first.Trust.PublicKey) != ed25519.PublicKeySize {
		return Preview{}, ErrUntrustedPlan
	}
	key := bytes.Clone(first.Trust.PublicKey)
	before, err := first.preview(index, doc, sig, start)
	if err != nil {
		return Preview{}, ErrUntrustedPlan
	}
	last, end, err := current()
	if err != nil || end.UTC().Before(start.UTC()) || last.Event != first.Event || last.Lock != first.Lock ||
		last.MaxTTLSeconds != first.MaxTTLSeconds || !bytes.Equal(key, last.Trust.PublicKey) || !bytes.Equal(key, first.Trust.PublicKey) ||
		first.Trust.ValidFrom != last.Trust.ValidFrom || first.Trust.ValidUntil != last.Trust.ValidUntil {
		return Preview{}, ErrUntrustedPlan
	}
	after, err := last.preview(index, doc, sig, end)
	if err != nil || before != after || !bytes.Equal(key, last.Trust.PublicKey) || !bytes.Equal(doc, document) || !bytes.Equal(sig, signature) {
		return Preview{}, ErrUntrustedPlan
	}
	return after, nil
}
