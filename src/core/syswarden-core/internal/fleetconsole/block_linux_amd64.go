package fleetconsole

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/peerread"
)

// BlockGrant is a server-side disclosure decision for an authenticated
// source-address control. A receipt position, IP or summary grant cannot
// select a block. Resolve the plan target independently before granting it.
type BlockGrant struct {
	// A recorded read cannot fall back to the ordinary offline path.
	Peer                                                    peerread.BlockBinding `json:"-"`
	Principal                                               Principal             `json:"-"`
	SessionSHA256                                           [sha256.Size]byte     `json:"-"`
	Role                                                    string                `json:"-"`
	Policy                                                  v5.RateReference      `json:"-"`
	Selection                                               v5.BlockSelection     `json:"-"`
	ValidFrom, ValidUntil                                   time.Time             `json:"-"`
	Enabled, Revoked, AllowPasswordTOTP, RequireDeviceBound bool                  `json:"-"`
	ReadBlock, ReadAddress, ReadReason, ReadControl         bool                  `json:"-"`
	// ReadTrace allows the connection receipt and evaluation timestamps together.
	ReadTrace bool `json:"-"`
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
	return renderBlock(records, nil, func() (BlockAccess, time.Time, time.Time, error) {
		a, at, err := current()
		if err != nil || a.Grant.Peer != (peerread.BlockBinding{}) {
			return BlockAccess{}, time.Time{}, time.Time{}, alertview.ErrUnavailable
		}
		return a, at, time.Time{}, nil
	})
}

// RenderPeerBlock requires records acquired under a separate browser grant.
// No terminal page, launcher grant or browser-supplied selection enters this
// read. The embedding server must check access again at delivery.
func RenderPeerBlock(ctx context.Context, r *peerread.Reader, row peerread.Row, records v5.BlockRecords, current func() (BlockAccess, error)) ([]byte, error) {
	return renderPeerBlock(ctx, r, row, records, nil, current)
}

func renderPeerBlock(ctx context.Context, r *peerread.Reader, row peerread.Row, records v5.BlockRecords,
	linked *incident.BlockIncident, current func() (BlockAccess, error)) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || current == nil || r == nil {
		return nil, alertview.ErrUnavailable
	}
	return renderBlock(records, linked, func() (BlockAccess, time.Time, time.Time, error) {
		a, err := current()
		if err != nil || ctx.Err() != nil {
			return BlockAccess{}, time.Time{}, time.Time{}, alertview.ErrUnavailable
		}
		g := a.Grant
		at, until, err := r.BlockWindow(row, g.Peer, g.Policy, g.Selection, records, a.Session.readUntil(g.ValidUntil.UTC()))
		if err != nil || ctx.Err() != nil {
			return BlockAccess{}, time.Time{}, time.Time{}, alertview.ErrUnavailable
		}
		return a, at, until, nil
	})
}

func renderBlock(records v5.BlockRecords, linked *incident.BlockIncident, current func() (BlockAccess, time.Time, time.Time, error)) ([]byte, error) {
	started := time.Now()
	first, at, peerUntil, err := current()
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
	if !peerUntil.IsZero() && peerUntil.Before(until) {
		until, next = peerUntil, "Refresh the selected peer report and recheck access before using this result again."
	}
	if !at.Before(until) {
		return nil, alertview.ErrUnavailable
	}
	var out bytes.Buffer
	view := panelData{Role: role, ReadAt: at.Format(time.RFC3339Nano), Block: &review, BlockIncident: linked,
		BlockUntil: until.Format(time.RFC3339Nano), BlockNext: next, BlockRecorded: !peerUntil.IsZero()}
	if review.Current != "unverified" {
		var timing alertview.BlockTiming
		var history []alertview.BlockMoment
		if first.Grant.ReadTrace {
			timing, history, err = alertview.ProjectBlockTrace(records, first.Grant.Selection, at, until)
			view.BlockTrace = true
		} else {
			timing, history, err = alertview.ProjectBlockHistory(review, at, until)
		}
		if err != nil {
			return nil, alertview.ErrUnavailable
		}
		view.BlockTiming, view.BlockHistory = &timing, history
	}
	if ratesPage.Execute(&out, view) != nil {
		return nil, alertview.ErrUnavailable
	}
	last, end, finalUntil, err := current()
	last, end = last.utc(), end.UTC()
	if err != nil || first != last || !peerUntil.Equal(finalUntil) || end.Before(at) || !end.Before(until) {
		return nil, alertview.ErrUnavailable
	}
	if _, ok := last.authorize(end); !ok {
		return nil, alertview.ErrUnavailable
	}
	// Reject a transition in either direction, including a future-dated
	// snapshot becoming eligible while the document was being built.
	again, err := v5.ReviewBlock(records, last.Grant.Selection, end)
	if err != nil || again != review || !peerUntil.IsZero() && time.Since(started) >= until.Sub(at) {
		return nil, alertview.ErrUnavailable
	}
	return out.Bytes(), nil
}

// This is an upper bound. An earlier revocation must still stop delivery.
func (a BlockAccess) reviewWindow(review v5.BlockReview) (time.Time, string) {
	end := a.Session.readUntil(a.Grant.ValidUntil.UTC())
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
	if _, ok := access.authorize(start); err != nil || !ok || access.Grant.Peer != (peerread.BlockBinding{}) || ctx.Err() != nil {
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

// ReadPeerBlockPage obtains the records from a private store under the
// selected peer's replay custody. Only a trusted server supplies current
// access, the peer row and the resolver. No ordinary read is a fallback.
func ReadPeerBlockPage(ctx context.Context, r *peerread.Reader, row peerread.Row, current func() (BlockAccess, error),
	resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || r == nil || current == nil || resolve == nil {
		return nil, alertview.ErrUnavailable
	}
	first, err := current()
	first = first.utc()
	if err != nil || ctx.Err() != nil || first.Grant.Peer == (peerread.BlockBinding{}) {
		return nil, alertview.ErrUnavailable
	}
	check := func() (BlockAccess, error) {
		a, err := current()
		if err != nil || a.utc() != first || ctx.Err() != nil {
			return BlockAccess{}, alertview.ErrUnavailable
		}
		return first, nil
	}
	g := first.Grant
	records, err := r.LookupBlock(ctx, row, g.Peer, g.Policy, g.Selection, first.Session.readUntil(g.ValidUntil), func(at time.Time) bool {
		a, err := check()
		_, allowed := a.authorize(at)
		return err == nil && allowed
	}, resolve)
	if err != nil || ctx.Err() != nil {
		return nil, alertview.ErrUnavailable
	}
	return RenderPeerBlock(ctx, r, row, records, check)
}
