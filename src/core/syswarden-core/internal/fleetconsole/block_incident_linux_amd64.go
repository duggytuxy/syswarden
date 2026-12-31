package fleetconsole

import (
	"context"
	"time"

	"syswarden-core/alertview"
	"syswarden-core/incident"
	"syswarden-core/peerread"
)

// BlockIncidentAccess authorizes counts and quality for the selected
// incident and its journal window. It grants no identifiers or timestamps.
// Resolve it with the block grant for the same viewer, scope and deadline.
type BlockIncidentAccess struct {
	Block        BlockAccess          `json:"-"`
	Replay       incident.BlockReplay `json:"-"`
	ReadIncident bool                 `json:"-"`
}

// ReadPeerBlockIncidentPage requires a trusted server to recheck the
// viewer, signer policy and publication grant on every call to current.
// Recheck again at delivery. Never serve a partial or cached result.
func ReadPeerBlockIncidentPage(ctx context.Context, r *peerread.Reader, row peerread.Row,
	current func() (BlockIncidentAccess, error), resolve peerread.ResolveBlockIncident) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || r == nil || current == nil || resolve == nil {
		return nil, alertview.ErrUnavailable
	}
	first, err := current()
	first.Block = first.Block.utc()
	g := first.Block.Grant
	if err != nil || ctx.Err() != nil || !first.ReadIncident || g.Peer == (peerread.BlockBinding{}) {
		return nil, alertview.ErrUnavailable
	}
	check := func() (BlockAccess, error) {
		a, err := current()
		a.Block = a.Block.utc()
		if err != nil || ctx.Err() != nil || a != first {
			return BlockAccess{}, alertview.ErrUnavailable
		}
		return first.Block, nil
	}
	until := first.Block.Session.readUntil(g.ValidUntil)
	records, history, err := r.LookupBlockIncident(ctx, row, g.Peer, g.Policy, g.Selection, first.Replay, until, func(at time.Time) bool {
		a, err := check()
		_, allowed := a.authorize(at)
		return err == nil && allowed
	}, resolve)
	if err != nil || ctx.Err() != nil {
		return nil, alertview.ErrUnavailable
	}
	return renderPeerBlock(ctx, r, row, records, &history, check)
}
