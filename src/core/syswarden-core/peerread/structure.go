package peerread

import (
	"context"
	"crypto/sha256"
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// StructureAccess is an independently authenticated disclosure for one
// v3 receipt obtained within the exact signed collector challenge.
// The receipt has no node identity. Its digest alone grants no access.
type StructureAccess struct {
	Scope                                          v5.RateReference      `json:"-"`
	PeerRevision                                   uint64                `json:"-"`
	Identity                                       v5.NodeIdentity       `json:"-"`
	Report                                         v5.NodeStateSelection `json:"-"`
	Digest                                         [sha256.Size]byte     `json:"-"`
	ValidFrom, ValidUntil                          time.Time             `json:"-"`
	ReadStructure, IncludeForward, IncludeDeclared bool                  `json:"-"`
}

// ReviewStructure projects an already acquired receipt. No new transport
// or lookup is started. Current must be a fast local check of the exact
// receipt, boot, namespace and viewer permissions. Reauthorize at use.
func (r *Reader) ReviewStructure(ctx context.Context, row Row, raw []byte, current func() (StructureAccess, error)) (v5.NativeStructureReview, error) {
	if r == nil || r.replay == nil || ctx == nil || ctx.Err() != nil || current == nil || len(raw) == 0 || len(raw) > v5.MaxNativeTopologyBytes {
		return v5.NativeStructureReview{}, ErrAuthority
	}
	collected, err := row.synchronizedReport()
	if err != nil {
		return v5.NativeStructureReview{}, ErrAuthority
	}
	check := func() (StructureAccess, time.Time, error) {
		g, err := current()
		if err != nil || ctx.Err() != nil || !g.ReadStructure || !g.IncludeForward || !g.IncludeDeclared ||
			g.Identity != row.entry.Identity || g.Report != row.entry.Selection || g.Digest == [sha256.Size]byte{} ||
			!utcTime(g.ValidFrom) || !utcTime(g.ValidUntil) || g.ValidUntil.Sub(g.ValidFrom) > v5.NativeTopologyLifetime {
			return StructureAccess{}, time.Time{}, ErrAuthority
		}
		at, bound, err := r.reviewWindow(func(batch []Row) bool { return slices.Contains(batch, row) }, func(t Trust, _ peerKeys) bool {
			return t.Scope == g.Scope && t.Revision == g.PeerRevision
		})
		if err != nil || row.until.After(bound) || !at.Before(row.until) || at.Before(g.ValidFrom) || !at.Before(g.ValidUntil) || ctx.Err() != nil {
			return StructureAccess{}, time.Time{}, ErrAuthority
		}
		return g, at, nil
	}
	start := time.Now()
	first, at, err := check()
	if err != nil || sha256.Sum256(raw) != first.Digest {
		return v5.NativeStructureReview{}, ErrAuthority
	}
	receipt, err := v5.DecodeNativeDeclared(raw)
	captured := time.UnixMilli(receipt.CapturedUnixMS)
	if err != nil || captured.Before(row.issuedAt) || captured.After(collected) {
		return v5.NativeStructureReview{}, ErrAuthority
	}
	result := receipt.Review(at, row.issuedAt.UnixMilli())
	until := result.RecheckAt
	for _, end := range []time.Time{row.until, first.ValidUntil} {
		if end.Before(until) {
			until = end
		}
	}
	if !at.Before(until) {
		return v5.NativeStructureReview{}, ErrAuthority
	}
	last, end, err := check()
	// A stalled wall clock cannot renew evidence or return elapsed time
	// spent checking the grant or persisting replay history at refresh.
	if err != nil || last != first || end.Before(at) || !end.Before(until) || ctx.Err() != nil ||
		time.Since(row.assessment.sampled) >= until.Sub(row.assessment.at) || time.Since(start) >= until.Sub(at) {
		return v5.NativeStructureReview{}, ErrAuthority
	}
	result.RecheckAt = until
	return result, nil
}
