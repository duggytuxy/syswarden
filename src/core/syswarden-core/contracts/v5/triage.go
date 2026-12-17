package v5

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	TriageSchema    = "syswarden.fleet-triage.v1"
	MaxTriageBytes  = 512 << 10
	MaxTriagePeers  = 512
	MaxTriageEvents = 1024
	TriageSeconds   = 90
)

var ErrInvalidTriage = errors.New("invalid historical fleet triage")

// Triage describes historical observations for one selected fleet population.
// At and Until are UTC Unix seconds. Scope and Selection bind the view but
// grant no access and establish no current enforcement state.
type Triage struct {
	Schema, Scope, Selection string
	Revision                 uint64
	At, Until                int64
	Group                    string
	Peers, Gaps              int
	Events                   []TriageEvent
}

// TriageEvent keeps receipt quality independent of the observed fields.
// Layer and Severity retain stale and partial qualifiers and absent states.
type TriageEvent struct {
	EventRef, Bucket, ReceivedAt, Receipt, Layer, Severity string
}

func triageDigest(s string) bool {
	return digest(s) && strings.TrimLeft(s, "0") != ""
}

func triageField(s string, check func(string) bool) bool {
	state, value, qualified := strings.Cut(s, "/")
	if qualified {
		return (state == Stale || state == Partial) && (Field{State: state, Value: value}).validate(check)
	}
	return check(s) || (Field{State: s}).validate(check)
}

func (t Triage) valid(schema string) bool {
	if t.Schema != schema || !triageDigest(t.Scope) || !triageDigest(t.Selection) ||
		t.Revision == 0 || t.At <= 0 || t.Until <= t.At || t.Until > 253402300799 ||
		t.Until-t.At > TriageSeconds || !member("all", "external", "internal", "needs_classification")(t.Group) ||
		t.Peers < 1 || t.Peers > MaxTriagePeers || t.Gaps < 0 || t.Gaps > t.Peers ||
		t.Events == nil || len(t.Events) > MaxTriageEvents {
		return false
	}
	layer := member("L2", "L3", "L4", "L5", "L6", "L7")
	severity := member("informational", "low", "medium", "high", "critical")
	keys := make(map[string]bool, len(t.Events))
	buckets := make(map[string][2]string)
	for _, e := range t.Events {
		if !triageDigest(e.EventRef) || keys[e.EventRef] || !triageDigest(e.Bucket) ||
			!member(Present, Stale)(e.Receipt) || !triageField(e.Layer, layer) || !triageField(e.Severity, severity) {
			return false
		}
		received, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
		if err != nil || received.Unix() < 0 || received.Unix() > t.At ||
			received.UTC().Format(time.RFC3339Nano) != e.ReceivedAt {
			return false
		}
		fields := [2]string{e.Layer, e.Severity}
		if previous, ok := buckets[e.Bucket]; ok && previous != fields {
			return false
		}
		keys[e.EventRef] = true
		buckets[e.Bucket] = fields
	}
	return true
}

// EncodeTriage preserves event order and emits compact struct-order JSON.
func EncodeTriage(t Triage) ([]byte, error) {
	if !t.valid(TriageSchema) {
		return nil, ErrInvalidTriage
	}
	return marshalTriage(t)
}

func marshalTriage(t any) ([]byte, error) {
	raw, err := json.Marshal(t)
	if err != nil || len(raw) > MaxTriageBytes {
		return nil, ErrInvalidTriage
	}
	return raw, nil
}

// DecodeTriage accepts only exact canonical bytes. The caller must independently
// authenticate the source, authorize the selection and check freshness.
func DecodeTriage(raw []byte) (Triage, error) {
	doc, err := parseTriage(raw, TriageSchema)
	if err != nil {
		return Triage{}, err
	}
	canonical, err := EncodeTriage(doc.Triage)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Triage{}, ErrInvalidTriage
	}
	return doc.Triage, nil
}

// Both versions share the same bounds. Each decoder must compare the original
// bytes against its own canonical encoding to reject missing or extra fields.
func parseTriage(raw []byte, schema string) (CoverageTriage, error) {
	// Keep the array raw until we can enforce its count while decoding.
	var doc struct {
		CoverageTriage
		Events json.RawMessage
	}
	if len(raw) == 0 || len(raw) > MaxTriageBytes || json.Unmarshal(raw, &doc) != nil || doc.Schema != schema {
		return CoverageTriage{}, ErrInvalidTriage
	}
	d := json.NewDecoder(bytes.NewReader(doc.Events))
	if token, err := d.Token(); err != nil || token != json.Delim('[') {
		return CoverageTriage{}, ErrInvalidTriage
	}
	t := doc.CoverageTriage
	t.Events = make([]TriageEvent, 0)
	for d.More() {
		var event TriageEvent
		if len(t.Events) >= MaxTriageEvents || d.Decode(&event) != nil {
			return CoverageTriage{}, ErrInvalidTriage
		}
		t.Events = append(t.Events, event)
	}
	return t, nil
}
