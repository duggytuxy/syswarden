package peerread

import (
	"bytes"
	"context"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// BlockAccess comes from the authenticated viewer authority for a single
// exact node report. The frame and membership revisions are independent.
type BlockAccess struct {
	Disclosure   v5.BlockDisclosure    `json:"-"`
	PeerRevision uint64                `json:"-"`
	Report       v5.NodeStateSelection `json:"-"`
}

// ReadBlockPage accepts only an uncached current row under recorded replay
// custody. Recheck the same report, membership and disclosure after lookup
// and projection. The resolver must honor cancellation and the supplied
// deadline. It runs in its own goroutine and may outlive this call. It must
// transfer ownership of its result and avoid retaining caller-owned state.
// The trusted launcher checks authorization again at use.
func (r *Reader) ReadBlockPage(ctx context.Context, row Row, investigation []byte,
	current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
	return r.readBlock(ctx, row, investigation, current, resolve, nil)
}

// Stage only in private storage. The caller must discard both descriptors
// on any error, including a failure of the final custody check.
func (r *Reader) readBlock(ctx context.Context, row Row, investigation []byte,
	current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error),
	stage func(v5.BlockDelivery) error) ([]byte, error) {
	if r == nil || r.replay == nil || ctx == nil || ctx.Err() != nil || current == nil || resolve == nil ||
		len(investigation) == 0 || len(investigation) > v5.MaxBlockInvestigationBytes {
		return nil, ErrAuthority
	}
	e := row.entry
	if row.assessment == nil || row.cached || e.ReportState != v5.Present || e.CurrentReachability != "reachable" ||
		e.ObservedAt.State != v5.Present || row.issuedAt.IsZero() ||
		e.ClockQuality.State != v5.Present || e.ClockQuality.Reported.Value != "synchronized" {
		return nil, ErrAuthority
	}
	collected, err := time.Parse(time.RFC3339Nano, e.CollectedAt)
	if err != nil {
		return nil, ErrAuthority
	}
	// A fresh collector receipt can carry an old agent measurement. Only
	// disclose a private control for a synchronized observation made within
	// the selected challenge, including its exact endpoints.
	observed, err := time.Parse(time.RFC3339Nano, e.ObservedAt.Reported.Value)
	if err != nil || observed.Before(row.issuedAt) || observed.After(collected) {
		return nil, ErrAuthority
	}
	parent := bytes.Clone(investigation)
	type readWindow struct {
		access    BlockAccess
		selection v5.BlockSelection
		at, limit time.Time
		sampled   time.Time
	}
	check := func() (readWindow, error) {
		access, err := current()
		g := access.Disclosure
		if err != nil || ctx.Err() != nil || access.Report != e.Selection || e.Identity != g.Selection.Attempt.ExpectedIdentity {
			return readWindow{}, ErrAuthority
		}
		now, bound, err := r.ReviewWindow(row, g.Scope, access.PeerRevision)
		sampled := time.Now()
		if err != nil || ctx.Err() != nil || row.until.After(bound) {
			return readWindow{}, ErrAuthority
		}
		selection, err := g.InvestigationSelection(parent, now, collected, row.until)
		limit := min(row.until.Unix(), g.ValidUntil.Unix())
		// Stop a pre-deadline read at the transition. A new review can
		// resolve a measurement taken at or after the attempt deadline.
		if selection.AttemptUntil > now.Unix() {
			limit = min(limit, selection.AttemptUntil)
		}
		if err != nil || !blockTimeLeft(now, limit) {
			return readWindow{}, ErrAuthority
		}
		return readWindow{access, selection, now, time.Unix(limit, 0), sampled}, nil
	}
	first, err := check()
	if err != nil {
		return nil, ErrAuthority
	}
	// Keep the elapsed budget from refresh, including time spent waiting
	// for a viewer or checking access. A stalled trusted clock must not
	// restart that budget. A clock advance can only shorten it.
	cutoffFor := func(until time.Time) time.Time {
		original := row.assessment.sampled.Add(until.Sub(row.assessment.at))
		latest := first.sampled.Add(until.Sub(first.at))
		if latest.Before(original) {
			return latest
		}
		return original
	}
	limit := cutoffFor(first.limit)
	if time.Until(limit) < time.Second {
		return nil, ErrAuthority
	}
	if timeout := time.Now().Add(r.timeout); timeout.Before(limit) {
		limit = timeout
	}
	lookup, cancel := context.WithDeadline(ctx, limit)
	deadline, _ := lookup.Deadline()
	records, err := r.resolveBlock(lookup, e.Identity, first.selection.Pins, resolve)
	// A timer callback can still be waiting to run when the store returns.
	late := lookup.Err() != nil || !time.Now().Before(deadline)
	cancel()
	if err != nil || late || ctx.Err() != nil {
		return nil, ErrAuthority
	}
	delivery, err := v5.ProjectBlockDelivery(records, first.access.Disclosure, parent, first.at, collected, row.until)
	if err != nil || ctx.Err() != nil || !blockTimeLeft(first.at, delivery.Until) {
		return nil, ErrAuthority
	}
	// Convert each trusted reading into a process deadline. A clock
	// advance can shorten the budget before staging. A subsequent stall
	// must never restore the time spent sealing the private descriptors.
	until := time.Unix(delivery.Until, 0)
	cutoff := cutoffFor(until)
	// A lookup can outlast the grant or lose replay custody. Check the
	// original projection before copying any private bytes into descriptors.
	recheck := func() bool {
		last, err := check()
		if err != nil || last.access != first.access || last.selection != first.selection || last.at.Before(first.at) || !blockTimeLeft(last.at, delivery.Until) {
			return false
		}
		if next := last.sampled.Add(until.Sub(last.at)); next.Before(cutoff) {
			cutoff = next
		}
		review, err := v5.ReviewBlock(records, first.selection, last.at)
		return err == nil && last.at.Before(review.EvidenceUntil) && last.at.Before(last.access.Disclosure.ValidUntil) &&
			time.Until(cutoff) >= time.Second && ctx.Err() == nil
	}
	if !recheck() {
		return nil, ErrAuthority
	}
	if stage != nil && (stage(delivery) != nil || ctx.Err() != nil || !recheck()) {
		return nil, ErrAuthority
	}
	return delivery.Page, nil
}

// Keep stalled private stores out of the inventory worker pool. A canceled
// request stops waiting, but the store retains its slot until it exits.
// No worker may project a page, stage a descriptor or update peer state.
func (r *Reader) resolveBlock(ctx context.Context, id v5.NodeIdentity, pins v5.BlockPins,
	resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) (v5.BlockRecords, error) {
	r.mu.Lock()
	if ctx.Err() != nil || len(r.resolving) >= MaxParallel || r.resolving[id] {
		r.mu.Unlock()
		return v5.BlockRecords{}, ErrAuthority
	}
	r.resolving[id] = true
	r.mu.Unlock()
	type result struct {
		records v5.BlockRecords
		err     error
	}
	done := make(chan result)
	go func() {
		reply := result{err: ctx.Err()}
		if reply.err == nil {
			reply.records, reply.err = resolve(ctx, pins)
		}
		r.mu.Lock()
		delete(r.resolving, id)
		r.mu.Unlock()
		select {
		case <-ctx.Done():
		case done <- reply:
		}
	}()
	select {
	case <-ctx.Done():
		return v5.BlockRecords{}, ErrAuthority
	case reply := <-done:
		return reply.records, reply.err
	}
}

// The terminal reads whole seconds. Round down only the deadline. Rounding
// down the handoff time could leave a single nanosecond for the launcher.
func blockTimeLeft(now time.Time, until int64) bool {
	return time.Unix(until, 0).Sub(now) >= time.Second
}
