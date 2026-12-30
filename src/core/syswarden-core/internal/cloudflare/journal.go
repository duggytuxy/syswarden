package cloudflare

import (
	"bytes"
	"crypto/ed25519"
	"strconv"
	"strings"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// These are private frames. Only a separate, authenticated receiver can
// supply an account identity. An export never chooses a journal or node.
func (r record) envelope(node, source string, received time.Time) v5.Event {
	field := func(value string) v5.Field { return v5.Field{State: v5.Present, Value: value} }
	unknown := v5.Field{State: v5.Unavailable}
	at := r.at.Format(time.RFC3339)
	key := strings.Join([]string{source, at, r.client.String(), r.ray, r.source, r.rule, strconv.Itoa(int(r.index))}, "\x00")
	code := "cloudflare.match."
	if r.index == 0 {
		code = "cloudflare.final."
	}
	return v5.Event{
		Schema: v5.EventSchema, EventID: field("cloudflare." + digest([]byte(key))), NodeID: field(node),
		ObservedAt: field(at), ReceivedAt: received.UTC().Format(time.RFC3339Nano), ClockQuality: "unknown",
		Provenance: v5.Provenance{Format: "native", SourceID: field(source), OriginalSHA256: field(r.original)},
		Subject:    v5.Subject{Kind: "ip", Address: field(r.client.String())}, ObservationCode: field(code + r.action), Layer: field("L7"),
		Severity: unknown, PolicyRef: unknown, ActionRef: unknown, ControlRef: unknown, EvidenceRef: unknown,
		Context: v5.ContextReferences{Reputation: unknown, Trust: unknown, History: unknown, Attribution: unknown},
	}
}

// Segment keeps the first delivery per event in arrival order. The exact
// original export, including all duplicates, must be pinned independently.
func (b Batch) Segment(start v5.JournalCursor, account string, received time.Time) ([]byte, v5.JournalCursor, error) {
	if len(b.rows) == 0 || !rulePattern.MatchString(account) || received.IsZero() {
		return nil, v5.JournalCursor{}, errInput
	}
	source := "cloudflare." + digest([]byte(account+"\x00"+b.scope.Zone+"\x00"+b.scope.Hostname))
	var data bytes.Buffer
	cursor := start
	for _, row := range b.rows {
		payload, err := v5.EncodeEvent(row.envelope(start.Identity.NodeID, source, received))
		if err != nil {
			return nil, v5.JournalCursor{}, errInput
		}
		frame, next, err := v5.EncodeEventJournalFrame(payload, cursor)
		if err != nil || len(frame) > v5.MaxJournalScanBytes-data.Len() {
			return nil, v5.JournalCursor{}, errInput
		}
		data.Write(frame)
		cursor = next
	}
	return data.Bytes(), cursor, nil
}

// Recovery is supplied independently of the untrusted export and frames.
type Recovery struct {
	Account, ExportSHA256 string
	Received              time.Time
	Context               v5.JournalCheckpointContext
	Expected              v5.JournalCheckpointAnchor
}

// Recover authenticates the journal publication, not a client IP ban.
func (b Batch) Recover(data, checkpoint, signature []byte, pins Recovery) (Summary, error) {
	if b.digest == "" || pins.ExportSHA256 != b.digest || len(data) > v5.MaxJournalScanBytes || len(checkpoint) > v5.MaxCheckpointBytes || len(signature) != ed25519.SignatureSize {
		return Summary{}, errInput
	}
	expected, end, err := b.Segment(pins.Context.Anchor.Cursor, pins.Account, pins.Received)
	if err != nil || end != pins.Expected.Cursor || !bytes.Equal(expected, data) {
		return Summary{}, errInput
	}
	_, anchor, err := v5.ReadAuthenticatedJournalSegment(data, checkpoint, signature, pins.Context, v5.MaxJournalScanBytes, len(b.rows))
	if err != nil || anchor != pins.Expected {
		return Summary{}, errInput
	}
	cp, err := v5.DecodeJournalCheckpoint(checkpoint)
	if err != nil {
		return Summary{}, errInput
	}
	at, err := time.Parse(time.RFC3339Nano, cp.RecordedAt)
	if err != nil || at.Before(pins.Received) {
		return Summary{}, errInput
	}
	return b.Summary(), nil
}
