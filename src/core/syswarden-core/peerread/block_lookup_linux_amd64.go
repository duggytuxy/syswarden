package peerread

import (
	"context"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// LookupBlock resolves only the selected records for a trusted in-process
// renderer. The caller must authorize the same disclosure before and after
// lookup and recheck BlockWindow during rendering. The store runs under the
// reader's existing per-node and global limits and must honor cancellation.
func (r *Reader) LookupBlock(ctx context.Context, row Row, binding BlockBinding, policy v5.RateReference,
	selection v5.BlockSelection, deadline time.Time, authorize func(time.Time) bool,
	resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) (v5.BlockRecords, error) {
	started := time.Now()
	if ctx == nil || ctx.Err() != nil || authorize == nil || resolve == nil {
		return v5.BlockRecords{}, ErrAuthority
	}
	first, err := r.blockReport(row, binding, policy, selection, deadline)
	if err != nil || ctx.Err() != nil || !authorize(first.at) {
		return v5.BlockRecords{}, ErrAuthority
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
		return v5.BlockRecords{}, ErrAuthority
	}
	lookup, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	cutoff, _ := lookup.Deadline()
	records, err := r.resolveBlock(lookup, row.entry.Identity, selection.Pins, resolve)
	if err != nil || lookup.Err() != nil || !time.Now().Before(cutoff) {
		return v5.BlockRecords{}, ErrAuthority
	}
	// A sample that became current during lookup cannot authorize the
	// original request. Check the original instant as well as delivery.
	initial, err := v5.ReviewBlock(records, selection, first.at)
	if err != nil || initial.Current == "unverified" {
		return v5.BlockRecords{}, ErrAuthority
	}
	last, until, err := r.BlockWindow(row, binding, policy, selection, records, deadline)
	if err != nil || last.Before(first.at) || !last.Before(end) || ctx.Err() != nil ||
		!authorize(last) || ctx.Err() != nil || time.Since(started) >= until.Sub(first.at) ||
		time.Since(row.assessment.sampled) >= until.Sub(row.assessment.at) {
		return v5.BlockRecords{}, ErrAuthority
	}
	return records, nil
}
