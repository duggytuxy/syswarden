package barracuda

import (
	"bytes"
	"errors"
	"strings"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// Bind the receiving node only from the caller's independent journal
// context. No application or client-supplied value can name a local node.
func (r observation) envelope(node, source string, received time.Time) v5.Event {
	field := func(value string) v5.Field { return v5.Field{State: v5.Present, Value: value} }
	unknown := v5.Field{State: v5.Unavailable}
	code := "barracuda." + strings.ToLower(r.action)
	if r.lockReported {
		code += ".lock_reported"
	}
	return v5.Event{
		Schema: v5.EventSchema, EventID: field("barracuda." + digest([]byte(source+"\x00"+r.eventID))), NodeID: field(node),
		ObservedAt: field(r.at.Format(time.RFC3339Nano)), ReceivedAt: received.UTC().Format(time.RFC3339Nano), ClockQuality: "unknown",
		Provenance: v5.Provenance{Format: "native", SourceID: field(source), OriginalSHA256: field(r.original)},
		Subject:    v5.Subject{Kind: "ip", Address: field(r.client.String())}, ObservationCode: field(code), Layer: field("L7"),
		Severity: unknown, PolicyRef: unknown, ActionRef: unknown, ControlRef: unknown, EvidenceRef: unknown,
		Context: v5.ContextReferences{Reputation: unknown, Trust: unknown, History: unknown, Attribution: unknown},
	}
}

func (b Batch) sourceID() string {
	return "barracuda." + digest([]byte(b.scope.Account+"\x00"+b.scope.Application+"\x00"+b.scope.Endpoint))
}

// Segment builds private frames for a single independently scoped receiver.
// It never writes a journal or promotes a reported lock to an action.
func (b Batch) Segment(start v5.JournalCursor, received time.Time) ([]byte, v5.JournalCursor, error) {
	if len(b.rows) == 0 || b.scope == (Scope{}) || received.IsZero() {
		return nil, v5.JournalCursor{}, errInput
	}
	source := b.sourceID()
	var data bytes.Buffer
	cursor := start
	for _, row := range b.rows {
		payload, err := v5.EncodeEvent(row.envelope(start.Identity.NodeID, source, received))
		if err != nil {
			return nil, v5.JournalCursor{}, err
		}
		frame, next, err := v5.EncodeEventJournalFrame(payload, cursor)
		if err != nil {
			return nil, v5.JournalCursor{}, err
		}
		data.Write(frame)
		cursor = next
	}
	return data.Bytes(), cursor, nil
}

// ExportSHA256 covers every delivery including repeats, order and framing.
// Keep it independently of the frames, which carry only unique observations.
func (b Batch) ExportSHA256() string { return b.exportSHA256 }

// VerifySegment requires the independently retained export digest and
// both cursors. An intact but shorter prefix is insufficient.
func (b Batch) VerifySegment(data []byte, start, end v5.JournalCursor, received time.Time, exportSHA256 string) error {
	if b.exportSHA256 != exportSHA256 || len(b.rows) == 0 || len(data) > v5.MaxJournalScanBytes {
		return errInput
	}
	ctx := v5.JournalReadContext{Start: start, MaxBytes: v5.MaxJournalScanBytes, MaxFrames: len(b.rows)}
	if _, err := v5.ReadEventJournalSegment(data, ctx, end); err != nil {
		return err
	}
	expected, cursor, err := b.Segment(start, received)
	if err != nil || cursor != end || !bytes.Equal(data, expected) {
		return errors.New("recovered Barracuda observations differ from the expected export")
	}
	return nil
}
