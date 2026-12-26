package fleetconsole

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
)

// BlockGrant is a server-side disclosure decision for an authenticated
// source-address control. A receipt position, IP or summary grant cannot
// select a block. Resolve the plan target independently before granting it.
type BlockGrant struct {
	Principal                                               Principal         `json:"-"`
	SessionSHA256                                           [sha256.Size]byte `json:"-"`
	Role                                                    string            `json:"-"`
	Policy                                                  v5.RateReference  `json:"-"`
	Selection                                               v5.BlockSelection `json:"-"`
	ValidFrom, ValidUntil                                   time.Time         `json:"-"`
	Enabled, Revoked, AllowPasswordTOTP, RequireDeviceBound bool              `json:"-"`
	ReadBlock, ReadAddress, ReadReason, ReadControl         bool              `json:"-"`
}

type BlockAccess struct {
	Session SessionEvidence `json:"-"`
	Grant   BlockGrant      `json:"-"`
}

func (a BlockAccess) utc() BlockAccess {
	a.Session = a.Session.utc()
	a.Grant.ValidFrom, a.Grant.ValidUntil = a.Grant.ValidFrom.UTC(), a.Grant.ValidUntil.UTC()
	return a
}

func (a BlockAccess) authorize(now time.Time) (string, bool) {
	g := a.Grant
	if !g.Enabled || g.Revoked || !g.ReadBlock || !g.ReadAddress || !g.ReadReason || !g.ReadControl ||
		!g.Policy.WellFormed() || strings.Trim(g.Policy.SHA256, "0") == "" || g.Policy != a.Session.Policy ||
		g.ValidFrom.IsZero() || now.Before(g.ValidFrom) || !now.Before(g.ValidUntil) ||
		g.ValidUntil.Sub(g.ValidFrom) > v5.TriageSeconds*time.Second {
		return "", false
	}
	return a.Session.readRole(now, g.Principal, g.SessionSHA256, g.Role, g.AllowPasswordTOTP, g.RequireDeviceBound)
}

// RenderBlock returns a private point-in-time review. The caller must enforce
// authorization again on delivery and discard the page on expiry or revocation.
// Never cache this document. It cannot authorize a change to the control.
func RenderBlock(records v5.BlockRecords, current func() (BlockAccess, time.Time, error)) ([]byte, error) {
	if current == nil {
		return nil, alertview.ErrUnavailable
	}
	first, at, err := current()
	first, at = first.utc(), at.UTC()
	role, ok := first.authorize(at)
	if err != nil || !ok {
		return nil, alertview.ErrUnavailable
	}
	review, err := v5.ReviewBlock(records, first.Grant.Selection, at)
	if err != nil {
		return nil, alertview.ErrUnavailable
	}
	until, next := first.reviewWindow(review)
	if !at.Before(until) {
		return nil, alertview.ErrUnavailable
	}
	var out bytes.Buffer
	view := panelData{Role: role, ReadAt: at.Format(time.RFC3339Nano), Block: &review,
		BlockUntil: until.Format(time.RFC3339Nano), BlockNext: next}
	if review.Current != "unverified" {
		timing, err := alertview.ProjectBlockTiming(review, at, until)
		if err != nil {
			return nil, alertview.ErrUnavailable
		}
		view.BlockTiming = &timing
	}
	if ratesPage.Execute(&out, view) != nil {
		return nil, alertview.ErrUnavailable
	}
	last, end, err := current()
	last, end = last.utc(), end.UTC()
	if err != nil || first != last || end.Before(at) || !end.Before(until) {
		return nil, alertview.ErrUnavailable
	}
	if _, ok := last.authorize(end); !ok {
		return nil, alertview.ErrUnavailable
	}
	// Reject a transition in either direction, including a future-dated
	// snapshot becoming eligible while the document was being built.
	again, err := v5.ReviewBlock(records, last.Grant.Selection, end)
	if err != nil || again != review {
		return nil, alertview.ErrUnavailable
	}
	return out.Bytes(), nil
}

// This is an upper bound. An earlier revocation must still stop delivery.
func (a BlockAccess) reviewWindow(review v5.BlockReview) (time.Time, string) {
	s := a.Session
	end := a.Grant.ValidUntil.UTC()
	limits := []time.Time{s.ExpiresAt, s.LastInteraction.Add(15 * time.Minute), s.CheckedAt.Add(time.Minute),
		s.AuthenticatedAt.Add(8 * time.Hour)}
	if s.Role != "read-only" {
		limits = append(limits, s.AuthenticatedAt.Add(5*time.Minute))
	}
	for _, limit := range limits {
		if !limit.IsZero() && limit.Before(end) {
			end = limit.UTC()
		}
	}
	// A viewer deadline never extends the control observation. Name both
	// requirements on a tie, without exposing session metadata.
	evidence := review.EvidenceUntil.UTC()
	switch {
	case evidence.IsZero(), evidence.Equal(end):
		return end, "Check access and request a fresh observation before the next review."
	case evidence.Before(end):
		return evidence, "Request a fresh observation before using this result again."
	default:
		return end, "Confirm access again before the next review. The control may outlast this view."
	}
}

// ReadBlockPage authorizes a private, synchronous read before consulting the
// record store. Only independently resolved pins reach the backend. The
// caller authenticates the session and must discard output on delivery loss.
func ReadBlockPage(ctx context.Context, current func() (BlockAccess, time.Time, error),
	resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || current == nil || resolve == nil {
		return nil, alertview.ErrUnavailable
	}
	access, start, err := current()
	access, start = access.utc(), start.UTC()
	if _, ok := access.authorize(start); err != nil || !ok || ctx.Err() != nil {
		return nil, alertview.ErrUnavailable
	}
	selection := access.Grant.Selection
	if selection.Validate() != nil {
		return nil, alertview.ErrUnavailable
	}
	records, err := resolve(ctx, selection.Pins)
	if err != nil || ctx.Err() != nil {
		return nil, alertview.ErrUnavailable
	}
	initial, err := v5.ReviewBlock(records, selection, start)
	if err != nil {
		return nil, alertview.ErrUnavailable
	}
	// Reject selection changes and both directions of a freshness transition
	// during acquisition. RenderBlock checks again after template execution.
	last := start
	page, err := RenderBlock(records, func() (BlockAccess, time.Time, error) {
		a, at, err := current()
		a, at = a.utc(), at.UTC()
		if err != nil || ctx.Err() != nil || at.Before(last) || a != access {
			return BlockAccess{}, time.Time{}, alertview.ErrUnavailable
		}
		review, err := v5.ReviewBlock(records, selection, at)
		if err != nil || review != initial {
			return BlockAccess{}, time.Time{}, alertview.ErrUnavailable
		}
		last = at
		return a, at, nil
	})
	if err != nil || ctx.Err() != nil {
		return nil, alertview.ErrUnavailable
	}
	return page, nil
}
