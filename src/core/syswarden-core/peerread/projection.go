package peerread

import (
	"time"

	v5 "syswarden-core/contracts/v5"
)

// Row preserves the authenticated source qualifiers separately from effective
// availability. It has no HA role, enforcement verdict or mutation authority.
type Row struct {
	entry  v5.NodeStateInventoryEntry
	cached bool
	until  time.Time
	// ReviewWindow checks the original collector challenge along with
	// the rest of the selected row before a private lookup.
	issuedAt time.Time
	// Each successful refresh owns a distinct timestamp, even if the clock
	// has not advanced. Holding one row retains no other peer's data.
	assessment *assessmentStamp
}

// A private block read can start long after refresh. Pair the trusted UTC
// assessment with process time before replay persistence and row delivery.
type assessmentStamp struct {
	at, sampled time.Time
}

// Entry returns a value copy at the assessment instant. A zero Row is invalid.
func (r Row) Entry() (v5.NodeStateInventoryEntry, bool) {
	return r.entry, r.entry.ReportState != ""
}

func (r Row) Cached() bool { return r.cached }

// CurrentUntil is exclusive and zero for noncurrent rows. It cannot replace
// reauthorization when reading, rendering or exporting again.
func (r Row) CurrentUntil() time.Time { return r.until }

func unavailable(id v5.NodeIdentity, reason string) Row {
	state := v5.Unavailable
	if reason == "report_rejected" || reason == "replay" {
		state = v5.Rejected
	}
	f := v5.NodeSnapshotFieldView{State: state, Reported: v5.Field{State: state}}
	return Row{entry: v5.NodeStateInventoryEntry{
		Identity: id, ReportState: state, Reason: reason, CurrentReachability: "unknown",
		Reachability: f.Reported, LastSuccessfulContact: f, ObservedAt: f, ClockQuality: f,
		AgentVersion: f, PolicyRef: f, ControlRef: f, IntegrationRef: f,
	}}
}

func stale(e v5.NodeStateInventoryEntry, reason string, cached bool) Row {
	e.ReportState, e.Reason, e.CurrentReachability = v5.Stale, reason, "unknown"
	e.Reachability.State = v5.Stale
	for _, field := range []*v5.NodeSnapshotFieldView{&e.LastSuccessfulContact, &e.ObservedAt, &e.ClockQuality, &e.AgentVersion, &e.PolicyRef, &e.ControlRef, &e.IntegrationRef} {
		if field.Reported.Value != "" {
			field.State = v5.Stale
		}
	}
	return Row{entry: e, cached: cached}
}

func (r *Reader) project(a Authorization, results []result, now time.Time) ([]Row, error) {
	members := make([]v5.NodeStateInventoryMember, len(a.Peers))
	reports := make([]v5.NodeStateInventoryReport, 0, len(a.Peers))
	for i, p := range a.Peers {
		members[i] = p.Member
		if data := results[i].document; data != nil {
			reports = append(reports, v5.NodeStateInventoryReport{Identity: p.Member.Identity, Document: data})
		}
	}
	inventory, err := v5.ResolveNodeStateInventory(a.inventory(now), members, reports)
	if err != nil {
		r.cache = nil
		return nil, ErrAuthority
	}
	entries := make(map[v5.NodeIdentity]v5.NodeStateInventoryEntry, len(a.Peers))
	for _, e := range inventory.Entries() {
		entries[e.Identity] = e
	}
	rows := make([]Row, len(a.Peers))
	next := make(map[v5.NodeIdentity]v5.NodeStateInventoryEntry)
	for i, p := range a.Peers {
		id := p.Member.Identity
		row := r.evaluate(p, entries[id], results[i].reason, now)
		if row.entry.ReportState == v5.Present || row.entry.ReportState == v5.Stale {
			next[id] = row.entry
			r.seen[id] = p
		}
		rows[i] = row
	}
	r.cache = next
	return rows, nil
}

func (r *Reader) evaluate(p Peer, e v5.NodeStateInventoryEntry, reason string, now time.Time) Row {
	id := p.Member.Identity
	old, seen := r.seen[id]
	if reason == "selection_changed" {
		return unavailable(id, reason)
	}
	if p.Sequence == 0 {
		return unavailable(id, "missing_report")
	}
	if seen && p != old && (p.Sequence <= old.Sequence || !p.IssuedAt.After(old.IssuedAt) ||
		p.Member.Selection.SnapshotID == old.Member.Selection.SnapshotID) {
		return unavailable(id, "replay")
	}
	if reason == "report_rejected" || e.ReportState == v5.Rejected {
		return unavailable(id, "report_rejected")
	}
	if reason != "" || p == old {
		cached, ok := r.cache[id]
		if reason == "" {
			reason = "replay"
		}
		if ok && p == old {
			// An exact retry or disconnect can disclose only the same authorized
			// historical values. No fallback on substitution or authority loss.
			return stale(cached, reason, true)
		}
		return unavailable(id, reason)
	}
	collected, _ := time.Parse(time.RFC3339Nano, e.CollectedAt)
	if (e.ReportState != v5.Present && e.ReportState != v5.Stale) || collected.Before(p.IssuedAt) {
		return unavailable(id, "report_rejected")
	}
	until, _ := time.Parse(time.RFC3339Nano, e.ValidUntil)
	if limit := p.IssuedAt.Add(r.trust.MaxReportAge); limit.Before(until) {
		until = limit
	}
	if r.trust.ValidUntil.Before(until) {
		until = r.trust.ValidUntil
	}
	if e.ReportState != v5.Present || !now.Before(until) {
		return stale(e, "report_expired", false)
	}
	return Row{entry: e, until: until, issuedAt: p.IssuedAt}
}

// synchronizedReport checks the collector challenge before allowing an
// independently authorized live read. The reader must also check that the
// exact row still belongs to the most recent refresh under replay custody.
func (row Row) synchronizedReport() (time.Time, error) {
	e := row.entry
	if row.assessment == nil || row.cached || e.ReportState != v5.Present || e.CurrentReachability != "reachable" ||
		e.ObservedAt.State != v5.Present || row.issuedAt.IsZero() ||
		e.ClockQuality.State != v5.Present || e.ClockQuality.Reported.Value != "synchronized" {
		return time.Time{}, ErrAuthority
	}
	collected, err := time.Parse(time.RFC3339Nano, e.CollectedAt)
	if err != nil {
		return time.Time{}, ErrAuthority
	}
	// A fresh collector receipt can carry an old agent measurement. Only
	// disclose a current reading for a synchronized observation made within
	// the selected challenge, including its exact endpoints.
	observed, err := time.Parse(time.RFC3339Nano, e.ObservedAt.Reported.Value)
	if err != nil || observed.Before(row.issuedAt) || observed.After(collected) {
		return time.Time{}, ErrAuthority
	}
	return collected, nil
}
