package alertview

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

// TriageGrant is a private authorization for this page, viewer and
// disclosure of repeated sensor observations. A regular page grant does
// not permit correlation. Page.Now is the fixed fleet assessment instant.
// Revision identifies this exact authorized page. PeerRevision binds the
// viewer's separate collector grant and can span multiple event pages.
type TriageGrant struct {
	Page                   ReadContext
	Scope                  v5.RateReference
	Revision, PeerRevision uint64
	AllowGrouping          bool
}

func (a TriageGrant) matches(b TriageGrant) bool {
	return b.AllowGrouping && b.Page.Access == Authorized && a.Scope == b.Scope &&
		a.Revision == b.Revision && a.PeerRevision == b.PeerRevision &&
		a.Page.Selection == b.Page.Selection && a.Page.MaxAge == b.Page.MaxAge &&
		a.Page.Now.Equal(b.Page.Now) && a.Page.ValidUntil.Equal(b.Page.ValidUntil) &&
		slices.Equal(a.Page.Pins, b.Page.Pins)
}

// ReadTriage rechecks both local authorities around the bounded projection.
// The reader must cover exactly the selected fleet group. It supplies the
// trusted delivery clock. Callers must not change inputs during the read.
// Every delivery, including a retry, requires a new read and independent pin.
func ReadTriage(reader *peerread.Reader, rows []peerread.Row, current func() (TriageGrant, error), fleet v5.FleetStateView, inputs []Input) ([]byte, error) {
	return readTriage(reader, rows, current, fleet, inputs, func(frame v5.Triage, _ []peerread.Row, _ time.Time) ([]byte, error) {
		return v5.EncodeTriage(frame)
	})
}

// Both formats must finish the same page and collector checks before
// encoding. The encoder receives only the checked row copy and final time.
type triageEncoder func(v5.Triage, []peerread.Row, time.Time) ([]byte, error)

func readTriage(reader *peerread.Reader, rows []peerread.Row, current func() (TriageGrant, error), fleet v5.FleetStateView, inputs []Input, encode triageEncoder) ([]byte, error) {
	if current == nil || len(rows) == 0 || len(rows) > peerread.MaxPeers || len(inputs) > MaxInputs {
		return nil, ErrUnavailable
	}
	suppliedRows, suppliedInputs := rows, inputs
	rows, inputs = slices.Clone(rows), slices.Clone(inputs)
	a, err := current()
	if err != nil || !a.AllowGrouping || a.Page.Access != Authorized || len(a.Page.Pins) > MaxInputs ||
		!fleet.InScope(a.Scope) || !fleet.AssessedAt().Equal(a.Page.Now) || a.Revision == 0 {
		return nil, ErrUnavailable
	}
	a.Page.Pins = slices.Clone(a.Page.Pins)
	start, end, err := reader.TriageWindow(rows, a.Scope, a.PeerRevision)
	if err != nil || start.Before(a.Page.Now) || !start.Before(a.Page.ValidUntil) ||
		!start.Before(a.Page.Now.Add(peerread.MaxAge)) {
		return nil, ErrUnavailable
	}
	page, err := Project(a.Page, fleet, inputs)
	if err != nil {
		return nil, err
	}
	peers := fleet.Entries()
	if len(peers) != len(rows) {
		return nil, ErrInvalidView
	}
	members := make(map[v5.NodeIdentity]bool, len(peers))
	for _, peer := range peers {
		members[peer.NodeState.Identity] = true
	}
	for _, row := range rows {
		entry, ok := row.Entry()
		if !ok || !members[entry.Identity] {
			return nil, ErrInvalidView
		}
		delete(members, entry.Identity)
	}
	events := triageEvents(page, inputs, a.Scope.SHA256)
	b, err := current()
	if err != nil || !a.matches(b) {
		return nil, ErrUnavailable
	}
	now, until, err := reader.TriageWindow(rows, a.Scope, a.PeerRevision)
	// The last peer lookup can reuse storage shared with the page resolver.
	// Verify all caller-owned slices after the final callback.
	if err != nil || now.Before(start) || !until.Equal(end) ||
		!slices.Equal(a.Page.Pins, b.Page.Pins) || !slices.Equal(rows, suppliedRows) ||
		!slices.Equal(inputs, suppliedInputs) {
		return nil, ErrUnavailable
	}
	return a.deliver(page.Group, rows, events, now, until, encode)
}

func triageField(f v5.Field) string {
	if f.State == v5.Present {
		return f.Value
	}
	if f.Value == "" {
		return f.State
	}
	return f.State + "/" + f.Value
}

// Project has already checked every input against independent canonical
// pins. Group only known observation codes within a single sensor and epoch.
// An event with an uncertain code has a bucket to itself. Do not equate
// repeated observations with a common actor, address, incident or decision.
func triageEvents(page View, inputs []Input, scope string) []v5.TriageEvent {
	buckets := make(map[string]string, len(page.Rows))
	for _, in := range inputs {
		id, e := in.Identity, in.Event
		key := rowKey(Pin{Identity: id, EventID: e.EventID.Value})
		if _, ok := buckets[key]; ok {
			continue
		}
		code := "individual/" + key
		if e.ObservationCode.State == v5.Present {
			code = "code/" + e.ObservationCode.Value
		}
		// Validated identifiers and closed fields exclude NUL.
		sum := sha256.Sum256([]byte(strings.Join([]string{"syswarden.triage.bucket.v1", scope, id.ClusterID, id.NodeID, id.Epoch,
			e.Provenance.SourceID.Value, e.Provenance.Format, code, triageField(e.Layer), triageField(e.Severity)}, "\x00")))
		buckets[key] = hex.EncodeToString(sum[:])
	}
	out := make([]v5.TriageEvent, len(page.Rows))
	for i, r := range page.Rows {
		out[i] = v5.TriageEvent{EventRef: r.Key, Bucket: buckets[r.Key], ReceivedAt: r.ReceivedAt, Receipt: r.ReceiptState,
			Layer: triageField(r.Layer), Severity: triageField(r.Severity)}
	}
	return out
}

func (a TriageGrant) deliver(group string, rows []peerread.Row, events []v5.TriageEvent, now, until time.Time, encode triageEncoder) ([]byte, error) {
	deadline := min(until.Unix(), a.Page.ValidUntil.Unix(), a.Page.Now.Unix()+v5.TriageSeconds)
	gaps := 0
	for _, row := range rows {
		entry, _ := row.Entry()
		if row.Cached() || entry.ReportState != v5.Present || !now.Before(row.CurrentUntil()) {
			gaps++
		} else {
			deadline = min(deadline, row.CurrentUntil().Unix())
		}
	}
	for i, e := range events {
		received, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
		if err != nil {
			return nil, ErrInvalidView
		}
		if limit := received.Add(a.Page.MaxAge); now.Before(limit) {
			deadline = min(deadline, limit.Unix())
		} else {
			events[i].Receipt = v5.Stale
		}
	}
	// Round every exclusive deadline down. Never round a subsecond
	// interval up to make a page displayable.
	if deadline <= now.Unix() {
		return nil, ErrUnavailable
	}
	raw, err := encode(v5.Triage{Schema: v5.TriageSchema, Scope: a.Scope.SHA256, Selection: a.Page.Selection.SHA256,
		Revision: a.Revision, At: now.Unix(), Until: deadline, Group: group, Peers: len(rows), Gaps: gaps, Events: events}, rows, now)
	if err != nil {
		return nil, ErrInvalidView
	}
	return raw, nil
}
