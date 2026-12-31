package peerread

import (
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// BlockBinding selects one recorded collector report. The viewer must
// independently authorize both the report and the exact four block records.
type BlockBinding struct {
	Scope    v5.RateReference      `json:"-"`
	Revision uint64                `json:"-"`
	Report   v5.NodeStateSelection `json:"-"`
}

type blockReport struct {
	at, until, collected time.Time
}

// Check the signed report independently of the separate verifier records.
func (r *Reader) blockReport(row Row, binding BlockBinding, policy v5.RateReference, selection v5.BlockSelection, deadline time.Time) (blockReport, error) {
	started := time.Now()
	collected, err := row.synchronizedReport()
	if err != nil || r == nil || r.replay == nil || !utcTime(deadline) || selection.Validate() != nil ||
		row.entry.Identity != selection.Attempt.ExpectedIdentity || row.entry.Selection != binding.Report {
		return blockReport{}, ErrAuthority
	}
	at, until, err := r.reviewWindow(func(rows []Row) bool { return slices.Contains(rows, row) }, func(t Trust, keys peerKeys) bool {
		return binding.Scope == t.Scope && binding.Revision == t.Revision && policy == keys.policy
	})
	if err != nil || !at.Before(deadline) || !at.Before(row.until) {
		return blockReport{}, ErrAuthority
	}
	for _, end := range []time.Time{row.until, deadline} {
		if end.Before(until) {
			until = end
		}
	}
	if time.Since(row.assessment.sampled) >= until.Sub(row.assessment.at) || time.Since(started) >= until.Sub(at) {
		return blockReport{}, ErrAuthority
	}
	return blockReport{at, until, collected}, nil
}

// BlockWindow limits an already acquired private control review to the
// current signed challenge. It grants no field access. Call before and
// after projection, with the original viewer deadline on both calls.
func (r *Reader) BlockWindow(row Row, binding BlockBinding, policy v5.RateReference, selection v5.BlockSelection, records v5.BlockRecords, deadline time.Time) (time.Time, time.Time, error) {
	started := time.Now()
	report, err := r.blockReport(row, binding, policy, selection, deadline)
	if err != nil {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	at, until := report.at, report.until
	review, err := v5.ReviewBlock(records, selection, at)
	if err != nil || review.Current == "unverified" {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	// Check the verifier's own clock. A timely node measurement or a later
	// collection cannot make an earlier control observation current.
	observed, err := time.Parse(time.RFC3339Nano, review.ObservedAt)
	if err != nil || observed.Before(row.issuedAt) || observed.After(report.collected) {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	if review.EvidenceUntil.Before(until) {
		until = review.EvidenceUntil
	}
	if !at.Before(until) || time.Since(row.assessment.sampled) >= until.Sub(row.assessment.at) || time.Since(started) >= until.Sub(at) {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	return at, until, nil
}
