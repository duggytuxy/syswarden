package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	triageSchemaV1   = "syswarden.fleet-triage.v1"
	triageSchemaV2   = "syswarden.fleet-triage.v2"
	triageMaxBytes   = 512 << 10
	triageMaxEvents  = 1024
	triageLastSecond = 253402300799
)

// ErrTriage reveals no part of a rejected delivery.
var ErrTriage = errors.New("fleet triage unavailable")

// This private wire format accepts only the exact compact encoding from core.
type triageFrame struct {
	Schema, Scope, Selection string
	Revision                 uint64
	At, Until                int64
	Group                    string
	Peers, Gaps              int
	Events                   triageEvents
	Coverage                 *triageCoverage `json:",omitempty"`
}

type triageCoverage struct {
	Missing, NotRequested, Deferred                       int
	Logs, Audit, Notifications, Reconciliation, Filtering triageSourceCounts
}

type triageSourceCounts struct {
	Observed, Degraded, Unavailable, Unknown int
}

type triageSourceRow struct {
	name   string
	counts triageSourceCounts
}

func (c *triageCoverage) sources() [5]triageSourceRow {
	return [5]triageSourceRow{
		{"Logs", c.Logs},
		{"Audit", c.Audit},
		{"Notifications", c.Notifications},
		{"Reconciliation", c.Reconciliation},
		{"Filtering", c.Filtering},
	}
}

// Subtract each bounded count so untrusted integers cannot wrap a sum.
func triagePartition(total int, counts ...int) bool {
	for _, n := range counts {
		if n < 0 || n > total {
			return false
		}
		total -= n
	}
	return total == 0
}

func (f triageFrame) validSchema(schema string) bool {
	if f.Schema != schema {
		return false
	}
	c := f.Coverage
	if schema == triageSchemaV1 {
		return c == nil
	}
	if schema != triageSchemaV2 || c == nil || c.Missing < f.Gaps ||
		!triagePartition(f.Peers, c.Missing, c.NotRequested, c.Deferred) {
		return false
	}
	for _, row := range c.sources() {
		s := row.counts
		if !triagePartition(f.Peers-c.Missing, s.Observed, s.Degraded, s.Unavailable, s.Unknown) {
			return false
		}
	}
	return true
}

type triageEvent struct {
	EventRef, Bucket, ReceivedAt, Receipt, Layer, Severity string
}

type triageEvents []triageEvent

// Bound allocation even for an array of empty objects or nulls.
func (events *triageEvents) UnmarshalJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('[') {
		return ErrTriage
	}
	out := make(triageEvents, 0)
	for dec.More() {
		var event triageEvent
		if len(out) == triageMaxEvents || dec.Decode(&event) != nil {
			return ErrTriage
		}
		out = append(out, event)
	}
	if token, err := dec.Token(); err != nil || token != json.Delim(']') {
		return ErrTriage
	}
	*events = out
	return nil
}

func triageDigest(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	nonzero := false
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

// Preserve the availability of each flattened v5 field.
func triageField(field string, values ...string) bool {
	switch field {
	case "missing", "unavailable", "rejected", "not_applicable":
		return true
	}
	if state, value, ok := strings.Cut(field, "/"); ok {
		if state != "partial" && state != "stale" {
			return false
		}
		field = value
	}
	return slices.Contains(values, field)
}

type triageGroup struct {
	events      []triageEvent
	received    []time.Time
	first, last time.Time
	stale       int
}

func (g *triageGroup) add(e triageEvent, at time.Time) {
	if len(g.events) == 0 || at.Before(g.first) {
		g.first = at
	}
	if len(g.events) == 0 || at.After(g.last) {
		g.last = at
	}
	if e.Receipt == "stale" {
		g.stale++
	}
	g.events = append(g.events, e)
	g.received = append(g.received, at)
}

// Group only by the complete bucket pin. Both groups and individual events
// follow the authorized order. Fractional timestamps require time comparisons.
func groupTriage(f triageFrame) ([]triageGroup, error) {
	seen := make(map[string]bool, len(f.Events))
	indices := make(map[string]int)
	var groups []triageGroup
	for _, e := range f.Events {
		if !triageDigest(e.EventRef) || seen[e.EventRef] || !triageDigest(e.Bucket) ||
			e.Receipt != "present" && e.Receipt != "stale" ||
			!triageField(e.Layer, "L2", "L3", "L4", "L5", "L6", "L7") ||
			!triageField(e.Severity, exactTriageSeverities()...) ||
			len(e.ReceivedAt) > len(time.RFC3339Nano) {
			return nil, ErrTriage
		}
		seen[e.EventRef] = true
		at, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
		if err != nil || at.Unix() < 0 || at.Unix() > f.At || at.UTC().Format(time.RFC3339Nano) != e.ReceivedAt {
			return nil, ErrTriage
		}
		i, exists := indices[e.Bucket]
		if !exists {
			i = len(groups)
			indices[e.Bucket] = i
			groups = append(groups, triageGroup{})
		}
		g := &groups[i]
		if exists && (g.events[0].Layer != e.Layer || g.events[0].Severity != e.Severity) {
			return nil, ErrTriage
		}
		g.add(e, at)
	}
	return groups, nil
}

// decodeTriage requires independent authorization of the exact delivery.
// The caller also enforces session scope and ordering across deliveries.
func decodeTriage(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time, schema string) (triageFrame, []triageGroup, error) {
	var f triageFrame
	if len(raw) == 0 || len(raw) > triageMaxBytes || expected == [32]byte{} || sha256.Sum256(raw) != expected ||
		!triageDigest(scope) || !triageDigest(selection) || revision == 0 || json.Unmarshal(raw, &f) != nil ||
		f.Scope != scope || f.Selection != selection || f.Revision != revision ||
		f.At <= 0 || f.At > now.Unix() || now.Unix() >= f.Until || f.Until > triageLastSecond || f.Until-f.At > 90 ||
		!slices.Contains([]string{"all", "external", "internal", "needs_classification"}, f.Group) ||
		f.Peers < 1 || f.Peers > 512 || f.Gaps < 0 || f.Gaps > f.Peers || f.Events == nil || !f.validSchema(schema) {
		return triageFrame{}, nil, ErrTriage
	}
	canonical, err := json.Marshal(f)
	if err != nil || !bytes.Equal(canonical, raw) {
		return triageFrame{}, nil, ErrTriage
	}
	groups, err := groupTriage(f)
	if err != nil {
		return triageFrame{}, nil, err
	}
	return f, groups, nil
}
