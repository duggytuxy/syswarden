package peerread

import (
	"context"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
)

// LookupBlock resolves only the selected records for a trusted in-process
// renderer. The caller must authorize the same disclosure before and after
// lookup and recheck BlockWindow during rendering. The store runs under the
// reader's existing per-node and global limits and must honor cancellation.
func (r *Reader) LookupBlock(ctx context.Context, row Row, binding BlockBinding, policy v5.RateReference,
	selection v5.BlockSelection, deadline time.Time, authorize func(time.Time) bool,
	resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) (v5.BlockRecords, error) {
	if resolve == nil {
		return v5.BlockRecords{}, ErrAuthority
	}
	got, err := r.lookupBlock(ctx, row, binding, policy, selection, deadline, authorize,
		func(ctx context.Context, pins v5.BlockPins, _ time.Time) (blockLookup, error) {
			records, err := resolve(ctx, pins)
			return blockLookup{records: records}, err
		})
	return got.records, err
}

// ResolveBlockIncident transfers the private history and a dedicated,
// independently authorized directory descriptor to the worker. The worker
// closes any returned descriptor, including on failure. Honor cancellation
// and transfer immutable inputs even if the request has already ended.
type ResolveBlockIncident func(context.Context, v5.BlockPins, incident.BlockReplay) (v5.BlockRecords, incident.ResponseBasis, error)

// LookupBlockIncident reads both selections in the same bounded worker.
// The caller rechecks the exact history grant, signer policy and peer scope
// on each authorization and through delivery. A failure returns neither part.
func (r *Reader) LookupBlockIncident(ctx context.Context, row Row, binding BlockBinding, policy v5.RateReference,
	selection v5.BlockSelection, replay incident.BlockReplay, deadline time.Time, authorize func(time.Time) bool,
	resolve ResolveBlockIncident) (v5.BlockRecords, incident.BlockIncident, error) {
	if resolve == nil || !replay.Matches(selection) {
		return v5.BlockRecords{}, incident.BlockIncident{}, ErrAuthority
	}
	got, err := r.lookupBlock(ctx, row, binding, policy, selection, deadline, authorize,
		func(ctx context.Context, pins v5.BlockPins, at time.Time) (blockLookup, error) {
			records, basis, err := resolve(ctx, pins, replay)
			if basis.Directory == nil {
				return blockLookup{}, ErrAuthority
			}
			var history incident.BlockIncident
			if err == nil && ctx.Err() == nil {
				history, err = basis.ReviewBlock(replay, selection, records, at)
			}
			if basis.Directory.Close() != nil || err != nil || ctx.Err() != nil {
				return blockLookup{}, ErrAuthority
			}
			return blockLookup{records: records, history: history}, nil
		})
	return got.records, got.history, err
}

type blockLookup struct {
	records v5.BlockRecords
	history incident.BlockIncident
}

func (r *Reader) lookupBlock(ctx context.Context, row Row, binding BlockBinding, policy v5.RateReference,
	selection v5.BlockSelection, deadline time.Time, authorize func(time.Time) bool,
	resolve func(context.Context, v5.BlockPins, time.Time) (blockLookup, error)) (blockLookup, error) {
	started := time.Now()
	if ctx == nil || ctx.Err() != nil || authorize == nil {
		return blockLookup{}, ErrAuthority
	}
	first, err := r.blockReport(row, binding, policy, selection, deadline)
	if err != nil || ctx.Err() != nil || !authorize(first.at) {
		return blockLookup{}, ErrAuthority
	}
	// A stalled wall clock cannot restore spent time, including the time
	// since refresh and the time spent checking membership. Stop a lookup
	// at the attempt boundary even before the verifier result is available.
	end := first.until
	if attempt := time.Unix(selection.AttemptUntil, 0); attempt.After(first.at) && attempt.Before(end) {
		end = attempt
	}
	remaining := min(r.timeout, end.Sub(first.at)-time.Since(started),
		end.Sub(row.assessment.at)-time.Since(row.assessment.sampled))
	if remaining <= 0 || ctx.Err() != nil {
		return blockLookup{}, ErrAuthority
	}
	lookup, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	cutoff, _ := lookup.Deadline()
	got, err := runBlockResolver(r, lookup, row.entry.Identity, func() (blockLookup, error) {
		return resolve(lookup, selection.Pins, first.at)
	})
	if err != nil || lookup.Err() != nil || !time.Now().Before(cutoff) {
		return blockLookup{}, ErrAuthority
	}
	// A sample that became current during lookup cannot authorize the
	// original request. Check the original instant as well as delivery.
	initial, err := v5.ReviewBlock(got.records, selection, first.at)
	if err != nil || initial.Current == "unverified" {
		return blockLookup{}, ErrAuthority
	}
	last, until, err := r.BlockWindow(row, binding, policy, selection, got.records, deadline)
	if err != nil || last.Before(first.at) || !last.Before(end) || ctx.Err() != nil ||
		!authorize(last) || ctx.Err() != nil || time.Since(started) >= until.Sub(first.at) ||
		time.Since(row.assessment.sampled) >= until.Sub(row.assessment.at) {
		return blockLookup{}, ErrAuthority
	}
	return got, nil
}
