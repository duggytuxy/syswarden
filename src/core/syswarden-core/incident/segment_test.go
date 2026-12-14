package incident

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func replayFixtureEvents(t *testing.T) (v5.Event, v5.Event) {
	t.Helper()
	ip, err := os.ReadFile("../contracts/v5/testdata/native-ip.json")
	if err != nil {
		t.Fatal(err)
	}
	link, err := os.ReadFile("../contracts/v5/testdata/native-l2.json")
	if err != nil {
		t.Fatal(err)
	}
	first, err := v5.DecodeEvent(ip)
	if err != nil {
		t.Fatal(err)
	}
	second, err := v5.DecodeEvent(link)
	if err != nil {
		t.Fatal(err)
	}
	return first, second
}

func replaySegmentFixture(t *testing.T) Segment {
	t.Helper()
	first, second := replayFixtureEvents(t)
	// The shared contract fixtures intentionally reuse one event ID.
	// Keep the first endpoint intact for the incident association fixture.
	second.EventID.Value = "event.fixture.2"
	return replayWithEvents(t, first, second)
}

func replayWithEvents(t *testing.T, events ...v5.Event) Segment {
	t.Helper()
	payloads := make([][]byte, len(events))
	for i, event := range events {
		data, err := v5.EncodeEvent(event)
		if err != nil {
			t.Fatal(err)
		}
		payloads[i] = data
	}
	return replayWithPayloads(t, 1, payloads...)
}

func replayWithPayloads(t *testing.T, first uint64, payloads ...[]byte) Segment {
	t.Helper()
	// Public, deterministic test input with no operational authority.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	id := v5.NodeIdentity{ClusterID: "cluster.fixture.1", NodeID: "node.fixture.1", Epoch: "generation.fixture.1"}
	zero := strings.Repeat("0", 64)
	begin := v5.JournalCursor{JournalID: "journal.fixture.1", Identity: id, NextSequence: first, PreviousSHA256: zero}
	ctx := v5.JournalCheckpointContext{
		Anchor: v5.JournalCheckpointAnchor{Cursor: begin, NextSequence: 1, PreviousSHA256: zero},
		Authority: v5.JournalCheckpointAuthority{JournalID: begin.JournalID, Identity: id, KeyID: "key.fixture.1",
			PublicKey: key.Public().(ed25519.PublicKey), FirstSequence: 1, LastSequence: 10},
	}
	var data []byte
	end := begin
	for _, payload := range payloads {
		frame, next, err := v5.EncodeEventJournalFrame(payload, end)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, frame...)
		end = next
	}
	position := func(c v5.JournalCursor) v5.JournalPosition {
		return v5.JournalPosition{NextSequence: strconv.FormatUint(c.NextSequence, 10), PreviousSHA256: c.PreviousSHA256}
	}
	cp := v5.JournalCheckpoint{Schema: v5.JournalCheckpointSchema, CheckpointID: "checkpoint.fixture.1", Sequence: "1",
		KeyID: ctx.Authority.KeyID, JournalID: begin.JournalID, Identity: id, PreviousCheckpointSHA256: zero,
		Start: position(begin), End: position(end), SegmentBytes: strconv.Itoa(len(data)),
		RecordedAt: "2026-01-01T00:00:02Z", ClockQuality: "unknown"}
	document, err := v5.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := v5.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(document)
	return Segment{Data: data, Checkpoint: document, Signature: ed25519.Sign(key, msg), Context: ctx,
		Expected: v5.JournalCheckpointAnchor{Cursor: end, NextSequence: 2, PreviousSHA256: hex.EncodeToString(sum[:])}}
}

func TestReadSegmentProjectionAndOwnership(t *testing.T) {
	s := replaySegmentFixture(t)
	got, err := readSegment(s, s.Context.Anchor.Cursor.Identity)
	if err != nil || len(got) != 2 {
		t.Fatal("valid segment refused", err)
	}
	first, second := replayFixtureEvents(t)
	second.EventID.Value = "event.fixture.2"
	clear(s.Data)
	for i, event := range []v5.Event{first, second} {
		entry := got[i]
		canonical, err := v5.EncodeEvent(event)
		if err != nil || !bytes.Equal(entry.payload, canonical) {
			t.Fatal("lost original payload", err)
		}
		sum := sha256.Sum256(canonical)
		want := Observation{
			Format:   event.Provenance.Format,
			Ref:      v5.IncidentRecordReference{Schema: v5.EventSchema, RecordID: event.EventID.Value, SHA256: hex.EncodeToString(sum[:])},
			Sequence: strconv.Itoa(i + 1), SourceID: event.Provenance.SourceID, ClockQuality: event.ClockQuality,
			ReceivedAt: event.ReceivedAt, ObservedAt: event.ObservedAt, Code: event.ObservationCode,
		}
		if entry.Observation != want {
			t.Fatal("projection changed event semantics")
		}
		wire, err := json.Marshal(entry)
		if err != nil || bytes.Contains(wire, []byte(event.Subject.Address.Value)) || bytes.Contains(wire, []byte("subject")) ||
			bytes.Contains(wire, []byte("payload")) || bytes.Contains(wire, []byte("address")) {
			t.Fatal("event payload escaped the internal binding", err)
		}
	}
}

func TestReadSegmentFirstOccurrenceUsesJournalSequence(t *testing.T) {
	first, second := replayFixtureEvents(t)
	first.ReceivedAt = "2026-01-01T00:00:02Z"
	first.ClockQuality = "unsynchronized"
	first.Provenance.SourceID.State = v5.Stale
	second.EventID.Value = "event.earlier"
	a, err := v5.EncodeEvent(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v5.EncodeEvent(second)
	if err != nil {
		t.Fatal(err)
	}
	s := replayWithPayloads(t, 9, a, a, b, a, b)
	for range 2 {
		got, err := readSegment(s, s.Context.Anchor.Cursor.Identity)
		if err != nil || len(got) != 2 || got[0].Sequence != "9" || got[1].Sequence != "11" ||
			got[0].Ref.RecordID != first.EventID.Value || got[1].Ref.RecordID != second.EventID.Value ||
			got[0].SourceID.State != v5.Stale || got[0].ClockQuality != "unsynchronized" || got[1].ObservedAt.State != v5.Missing {
			t.Fatal("time or delivery order changed the replay", err)
		}
	}
}

func TestReadSegmentConflictingDeliveries(t *testing.T) {
	first, second := replayFixtureEvents(t)
	s := replayWithEvents(t, first, second)
	golden, err := os.ReadFile("../contracts/v5/testdata/checkpoint-two-events.json")
	if err != nil || !bytes.Equal(bytes.TrimSuffix(golden, []byte("\n")), s.Checkpoint) {
		t.Fatal("conflict fixture changed", err)
	}
	a, err := v5.EncodeEvent(first)
	if err != nil {
		t.Fatal(err)
	}
	padded := append([]byte(" "), a...)
	changed := first
	changed.ClockQuality = "synchronized"
	for _, input := range []Segment{s, replayWithEvents(t, first, first, changed), replayWithPayloads(t, 1, padded, a)} {
		if got, err := readSegment(input, input.Context.Anchor.Cursor.Identity); err != errReplayEventConflict || got != nil {
			t.Fatal("ambiguous event identity exposed a partial result", err)
		}
	}
}

func TestReadSegmentTrustAndBounds(t *testing.T) {
	for name, mutate := range map[string]func(*Segment){
		"missing-end":               func(s *Segment) { s.Expected = v5.JournalCheckpointAnchor{} },
		"wrong-checkpoint":          func(s *Segment) { s.Expected.PreviousSHA256 = strings.Repeat("b", 64) },
		"wrong-checkpoint-sequence": func(s *Segment) { s.Expected.NextSequence++ },
		"wrong-end":                 func(s *Segment) { s.Expected.Cursor.PreviousSHA256 = strings.Repeat("c", 64) },
		"wrong-journal":             func(s *Segment) { s.Expected.Cursor.JournalID = "journal.other" },
		"wrong-epoch":               func(s *Segment) { s.Expected.Cursor.Identity.Epoch = "generation.other" },
		"wrong-start":               func(s *Segment) { s.Context.Anchor.Cursor.NextSequence++ },
		"unauthorized":              func(s *Segment) { s.Context.Authority.FirstSequence++ },
		"tampered-signature":        func(s *Segment) { s.Signature[0] ^= 1 },
		"truncated-signature":       func(s *Segment) { s.Signature = s.Signature[:1] },
		"oversized-checkpoint":      func(s *Segment) { s.Checkpoint = make([]byte, v5.MaxCheckpointBytes+1) },
		"oversized-segment":         func(s *Segment) { s.Data = make([]byte, v5.MaxJournalScanBytes+1) },
		"incomplete-tail":           func(s *Segment) { s.Data = s.Data[:len(s.Data)-1] },
		"corrupt-tail":              func(s *Segment) { s.Data[len(s.Data)-1] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			s := replaySegmentFixture(t)
			id := s.Context.Anchor.Cursor.Identity
			mutate(&s)
			if got, err := readSegment(s, id); err != errReplaySegment || got != nil {
				t.Fatal("invalid segment exposed observations", err)
			}
		})
	}
	s := replayWithEvents(t)
	id := s.Context.Anchor.Cursor.Identity
	if got, err := readSegment(s, id); err != nil || len(got) != 0 {
		t.Fatal("unexpected empty segment", err)
	}
	id.ClusterID = "cluster.other"
	if got, err := readSegment(s, id); err != errReplaySegment || got != nil {
		t.Fatal("foreign cluster accepted", err)
	}
}
