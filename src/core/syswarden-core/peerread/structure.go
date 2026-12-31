package peerread

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"strings"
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

// StructureSample binds one submitted receipt to the independent pin for
// its exact node, boot and namespace. Only Identity is set for an explicit
// gap. Never use a receipt to supply its own digest or challenge time.
type StructureSample struct {
	Identity       v5.NodeIdentity   `json:"-"`
	Digest         [sha256.Size]byte `json:"-"`
	EarliestUnixMS int64             `json:"-"`
	Wire           []byte            `json:"-"`
}

// StructureWindow checks the complete recorded refresh and the selected
// fleet in one registry lookup. Call before and after projection under a
// separate disclosure grant. Rows follow refresh order, samples follow
// fleet order. Supply the earliest viewer or grant deadline. The returned
// instants confer no permission to read counts.
func (r *Reader) StructureWindow(rows []Row, fleet v5.FleetStateView, revision uint64, samples []StructureSample, deadline time.Time) (time.Time, time.Time, error) {
	return r.structureWindow(rows, fleet, revision, samples, deadline, nil, nil, nil)
}

// StructureTimeline keeps the two measurements inside the same authenticated
// challenge. Capture and node observation may occur in either order. The
// collector must have received both by assessment. Only affected positions
// with current receipts can carry times.
type StructureTimeline struct {
	Source                                      string    `json:"-"`
	Challenge, Capture, Observation, Collection time.Time `json:"-"`
	// ReportAtCutoff marks a report that reaches its own exclusive
	// boundary at the end of the entire review. Keep later limits private.
	ReportAtCutoff bool `json:"-"`
	// Each comparison covers only affected positions with current
	// timing. Preserve every exact tie, even in a different fleet order.
	OldestObservation, OldestCapture bool `json:"-"`
	// Compare positive waits for capture, collection and assessment separately.
	// Zero elapsed time carries no follow-up priority.
	LongestToCapture, LongestToCollection, LongestAfterCollection bool `json:"-"`
}

// StructureTimelines requires a separate disclosure for report origins and
// timing on the full selection. Never reuse these private times after expiry.
func (r *Reader) StructureTimelines(rows []Row, fleet v5.FleetStateView, revision uint64, samples []StructureSample, deadline time.Time, allowTiming bool) (time.Time, time.Time, []StructureTimeline, error) {
	if !allowTiming || len(rows) == 0 || len(rows) > MaxPeers || len(rows) != len(samples) {
		return time.Time{}, time.Time{}, nil, ErrAuthority
	}
	times := make([]StructureTimeline, len(rows))
	sources := make([]string, len(rows))
	at, until, err := r.structureWindow(rows, fleet, revision, samples, deadline, sources, times, nil)
	if err != nil {
		return time.Time{}, time.Time{}, nil, err
	}
	for i, source := range sources {
		times[i].Source = source
	}
	return at, until, times, nil
}

func (r *Reader) structureWindow(rows []Row, fleet v5.FleetStateView, revision uint64, samples []StructureSample,
	deadline time.Time, sources []string, times []StructureTimeline, checks []string) (time.Time, time.Time, error) {
	if r == nil || r.replay == nil || len(rows) == 0 || len(rows) > MaxPeers || len(rows) != len(samples) {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	// A resolver can reuse caller storage during the registry lookup.
	// Keep the exact authorized rows and pin values across that callback.
	started := time.Now()
	suppliedRows, suppliedSamples := rows, samples
	rows, samples = slices.Clone(rows), slices.Clone(samples)
	at, until, err := r.reviewWindow(func(batch []Row) bool {
		return slices.Equal(batch, rows)
	}, func(t Trust, keys peerKeys) bool {
		return revision == t.Revision && fleet.InScope(t.Scope) && fleet.UnderPolicy(keys.policy) &&
			fleet.InMembership(r.checkpoint.Snapshot)
	})
	if err != nil || !slices.Equal(suppliedRows, rows) || at.Before(fleet.AssessedAt()) || !utcTime(deadline) || !at.Before(deadline) {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	if deadline.Before(until) {
		until = deadline
	}
	entries := fleet.Entries()
	if len(entries) != len(samples) {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	byID := make(map[v5.NodeIdentity]Row, len(rows))
	for _, row := range rows {
		byID[row.entry.Identity] = row
	}
	var oldestObservation, oldestCapture time.Time
	var longestToCapture, longestToCollection, longestAfterCollection time.Duration
	for i, sample := range samples {
		row, ok := byID[sample.Identity]
		current := suppliedSamples[i]
		if !ok || entries[i].NodeState.Identity != sample.Identity || current.Identity != sample.Identity ||
			current.Digest != sample.Digest || current.EarliestUnixMS != sample.EarliestUnixMS ||
			len(sample.Wire) > v5.MaxNativeTopologyBytes || !bytes.Equal(current.Wire, sample.Wire) {
			return time.Time{}, time.Time{}, ErrAuthority
		}
		if sample.Digest == ([sha256.Size]byte{}) {
			if len(sample.Wire) != 0 || sample.EarliestUnixMS != 0 {
				return time.Time{}, time.Time{}, ErrAuthority
			}
			// Only a reader allowed to see origins can distinguish a
			// synchronized collector report from a gap in both readings.
			if sources != nil {
				var limit time.Time
				var check string
				sources[i], check, limit = row.structureGap(entries[i].NodeState, fleet.AssessedAt())
				if checks != nil {
					checks[i] = check
					// Even an inconclusive assessment of a present report
					// cannot disclose a specific check past its deadline.
					if !row.until.IsZero() {
						limit = row.until
					}
				}
				if !limit.IsZero() && limit.Before(until) {
					until = limit
				}
			}
			continue
		}
		// A historical report cannot corroborate a present finding. Only
		// an independently selected gap can represent a missing peer.
		collected, err := row.synchronizedReport()
		if err != nil || entries[i].NodeState != row.entry || !at.Before(row.until) ||
			sha256.Sum256(sample.Wire) != sample.Digest ||
			sample.EarliestUnixMS != row.issuedAt.UnixMilli() {
			return time.Time{}, time.Time{}, ErrAuthority
		}
		receipt, err := v5.DecodeNativeDeclared(sample.Wire)
		capture := time.UnixMilli(receipt.CapturedUnixMS)
		if err != nil || capture.Before(row.issuedAt) || capture.After(collected) {
			return time.Time{}, time.Time{}, ErrAuthority
		}
		// Expired receipts can only contribute a stale count. An expired
		// window during a read still invalidates all previously fresh rows.
		review := receipt.Review(fleet.AssessedAt(), sample.EarliestUnixMS)
		if sources != nil {
			sources[i] = "Supplied"
		}
		if checks != nil {
			checks[i] = receiptCheck(review)
		}
		if times != nil && review.Finding != v5.Stale && review.Finding != "matched" {
			observed, err := time.Parse(time.RFC3339Nano, row.entry.ObservedAt.Reported.Value)
			if err != nil || collected.After(fleet.AssessedAt()) || review.RecheckAt.IsZero() {
				return time.Time{}, time.Time{}, ErrAuthority
			}
			times[i].Challenge, times[i].Capture = row.issuedAt.UTC(), capture.UTC()
			times[i].Observation, times[i].Collection = observed.UTC(), collected.UTC()
			if oldestObservation.IsZero() || observed.Before(oldestObservation) {
				oldestObservation = observed
			}
			if oldestCapture.IsZero() || capture.Before(oldestCapture) {
				oldestCapture = capture
			}
			// Compare the actual challenge instants. The conservative
			// millisecond boundary governs expiry only.
			longestToCapture = max(longestToCapture, capture.Sub(row.issuedAt))
			longestToCollection = max(longestToCollection, collected.Sub(capture))
			longestAfterCollection = max(longestAfterCollection, fleet.AssessedAt().Sub(collected))
		}
		if review.Finding != v5.Stale && review.RecheckAt.Before(until) {
			until = review.RecheckAt
		}
		if row.until.Before(until) {
			until = row.until
		}
	}
	// A later position, including an otherwise matching node, can shorten
	// the review. Compare exact instants only after checking every slot.
	for i, timeline := range times {
		if !timeline.Capture.IsZero() {
			times[i].ReportAtCutoff = byID[samples[i].Identity].until.Equal(until)
			times[i].OldestObservation = timeline.Observation.Equal(oldestObservation)
			times[i].OldestCapture = timeline.Capture.Equal(oldestCapture)
			times[i].LongestToCapture = longestToCapture > 0 && timeline.Capture.Sub(timeline.Challenge) == longestToCapture
			times[i].LongestToCollection = longestToCollection > 0 && timeline.Collection.Sub(timeline.Capture) == longestToCollection
			times[i].LongestAfterCollection = longestAfterCollection > 0 && fleet.AssessedAt().Sub(timeline.Collection) == longestAfterCollection
		}
	}
	stamp := rows[0].assessment
	if stamp == nil || !at.Before(until) || time.Since(stamp.sampled) >= until.Sub(stamp.at) || time.Since(started) >= until.Sub(at) {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	return at, until, nil
}

// A difference can take priority over an unknown layer in the overall
// finding. Only inspect the reviewed layer states, never the older wire.
func receiptCheck(review v5.NativeStructureReview) string {
	if review.Finding == v5.Stale {
		return "Request a fresh firewall observation and discard the expired findings."
	}
	// With no usable generation, the projection omits input and ingress.
	if review.Input == "" {
		return "Check collector access to the firewall and request a new observation of all four layers."
	}
	// One absent input table accounts for three missing checks. Ingress
	// uses a separate table, even when both were missing in this sample.
	var advice []string
	if review.Input == "missing" {
		advice = append(advice, "Check the shared input table first. Forwarding and declared rules depend on it.")
	} else if review.Forward == "missing" {
		advice = append(advice, "Check the forwarding chain in the observed input table.")
	}
	if review.Ingress == "missing" {
		advice = append(advice, "Check the separate ingress table and expected devices.")
	}
	if review.Input == "unknown" || review.Ingress == "unknown" || review.Forward == "unknown" || review.Declared == "unknown" {
		advice = append(advice, "Check access to the inconclusive layers and repeat those measurements.")
	}
	return strings.Join(advice, " ")
}

// StructureSources adds the recorded origin of each slot in fleet order.
// Require separate permission for positions and report availability on
// the whole selection. A gap pin always withholds the underlying receipt,
// including when the same peer supplied a usable collector report.
func (r *Reader) StructureSources(rows []Row, fleet v5.FleetStateView, revision uint64, samples []StructureSample, deadline time.Time) (time.Time, time.Time, []string, error) {
	if len(rows) == 0 || len(rows) > MaxPeers || len(rows) != len(samples) {
		return time.Time{}, time.Time{}, nil, ErrAuthority
	}
	sources := make([]string, len(rows))
	at, until, err := r.structureWindow(rows, fleet, revision, samples, deadline, sources, nil, nil)
	if err != nil {
		return time.Time{}, time.Time{}, nil, err
	}
	return at, until, sources, nil
}

// StructureFollowUp adds a bounded next check for a recorded gap. No
// report content, identity or internal error is part of the advice.
type StructureFollowUp struct {
	StructureTimeline `json:"-"`
	Check             string `json:"-"`
}

// StructureFollowUps requires separate authorization for collector checks
// on every position. A timing grant remains independent. Resolve the whole
// selection once so the advice and optional times share one read window.
func (r *Reader) StructureFollowUps(rows []Row, fleet v5.FleetStateView, revision uint64, samples []StructureSample,
	deadline time.Time, allowChecks, allowTiming bool) (time.Time, time.Time, []StructureFollowUp, error) {
	if !allowChecks || len(rows) == 0 || len(rows) > MaxPeers || len(rows) != len(samples) {
		return time.Time{}, time.Time{}, nil, ErrAuthority
	}
	sources, checks := make([]string, len(rows)), make([]string, len(rows))
	var times []StructureTimeline
	if allowTiming {
		times = make([]StructureTimeline, len(rows))
	}
	at, until, err := r.structureWindow(rows, fleet, revision, samples, deadline, sources, times, checks)
	if err != nil {
		return time.Time{}, time.Time{}, nil, err
	}
	out := make([]StructureFollowUp, len(rows))
	for i := range out {
		if allowTiming {
			out[i].StructureTimeline = times[i]
		}
		out[i].Source, out[i].Check = sources[i], checks[i]
	}
	return at, until, out, nil
}

// A timeout may cover a queued read. A busy slot may belong to another
// operation. Neither is evidence about the remote firewall or its host.
// Never display backend errors or the raw reason supplied by the adapter.
func (row Row) acquisitionCheck(fallback string) string {
	switch row.entry.Reason {
	case "timeout":
		return "Check the collection deadline and queue before requesting a new report."
	case "busy":
		return "Check outstanding collector reads before retrying."
	case "replay":
		return "Check report sequence and replay history. Request a new observation."
	default:
		return fallback
	}
}

// A selected collector report can be available even when no firewall
// sample was selected. Never extend that distinction past report expiry.
func (row Row) structureGap(entry v5.NodeStateInventoryEntry, assessed time.Time) (string, string, time.Time) {
	switch {
	case row.cached:
		return "Cached only", row.acquisitionCheck("Request a new collector report before inspecting the firewall."), time.Time{}
	case row.entry.ReportState == v5.Stale:
		return "Stale report", "Check the collection window and source clock.", time.Time{}
	case row.entry.ReportState == v5.Rejected:
		return "Rejected report", row.acquisitionCheck("Verify membership, report selection and replay history."), time.Time{}
	case row.entry.ReportState == v5.Unavailable && row.entry.Reason == "selection_changed":
		return "No report", "Recheck the selected inventory and collector report together.", time.Time{}
	case row.entry.ReportState == v5.Unavailable:
		return "No report", row.acquisitionCheck("Check collector availability and last contact."), time.Time{}
	case entry != row.entry:
		return "Unverified report", "Recheck the selected inventory and collector report together.", time.Time{}
	case row.entry.CurrentReachability != "reachable":
		return "Unverified report", "Confirm reachability before requesting a fresh report.", time.Time{}
	}
	collected, err := row.synchronizedReport()
	if err != nil || collected.After(assessed) || row.until.IsZero() {
		return "Unverified report", "Check clock synchronization and the observation window.", time.Time{}
	}
	return "No receipt", "Check access to the firewall sample and its collection.", row.until
}
