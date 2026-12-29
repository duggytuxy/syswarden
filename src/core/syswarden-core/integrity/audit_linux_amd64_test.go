package integrity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

func auditFixtureCursor() contracts.JournalCursor {
	return contracts.JournalCursor{
		JournalID:    "journal.fixture",
		Identity:     contracts.NodeIdentity{ClusterID: "cluster.fixture", NodeID: "node.fixture", Epoch: "epoch.fixture"},
		NextSequence: 1, PreviousSHA256: strings.Repeat("0", 64),
	}
}

const auditSegmentName = "segment-0123456789abcdef0123456789abcdef.swj"

func auditDirectory(t *testing.T) (*os.Root, *os.File) {
	t.Helper()
	root, dir := captureFixture(t)
	if err := root.Chmod(".", 0700); err != nil { // #nosec G302 -- [0700] This mode matches the private directory mode required for audit journal segment creation.
		t.Fatal(err)
	}
	return root, dir
}

func auditFixtureSegment(t *testing.T, start contracts.JournalCursor, limits journal.Limits) *journal.Segment {
	t.Helper()
	_, dir := auditDirectory(t)
	s, err := journal.CreateSegment(dir, auditSegmentName, start, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestAppendAuditObservations(t *testing.T) {
	codes := []string{
		"baseline_proposed", "baseline_approved", "baseline_rejected", "baseline_ambiguous",
		"baseline_changed", "baseline_expired", "baseline_unavailable",
	}
	start := auditFixtureCursor()
	limits := journal.Limits{MaxBytes: contracts.MaxJournalScanBytes, MaxFrames: len(codes)}
	s := auditFixtureSegment(t, start, limits)
	when := time.Date(2026, 8, 1, 1, 2, 3, 123400000, time.UTC)
	cursor := start
	for _, code := range codes {
		next, err := appendAudit(s, cursor, when, code, sha256.Sum256([]byte(code)))
		if err != nil || next.NextSequence != cursor.NextSequence+1 {
			t.Fatal("audit append failed", err)
		}
		cursor = next
	}
	snap, err := s.Snapshot()
	if err != nil || snap.Start != start || snap.End != cursor || snap.Frames != len(codes) {
		t.Fatal("snapshot differs from acknowledged events", err)
	}
	scan, err := contracts.ReadEventJournalSegment(snap.Data, contracts.JournalReadContext{
		Start: start, MaxBytes: limits.MaxBytes, MaxFrames: limits.MaxFrames,
	}, cursor)
	if err != nil || len(scan.Records) != len(codes) {
		t.Fatal("complete audit history unavailable", err)
	}
	unknown := contracts.Field{State: contracts.Unavailable}
	na := contracts.Field{State: contracts.NotApplicable}
	present := func(v string) contracts.Field { return contracts.Field{State: contracts.Present, Value: v} }
	ids := make(map[string]bool)
	for i, record := range scan.Records {
		e, err := contracts.DecodeEvent(record.Payload)
		if err != nil || e.EventID != present(record.Header.EventID) || ids[e.EventID.Value] {
			t.Fatal("invalid or duplicate audit identifier", err)
		}
		ids[e.EventID.Value] = true
		if i == 0 && e.EventID.Value != "baseline.0305bcb695e6f75324bca61268bf2ed086cb0125e8a44f32a1877d7a9df2e835" {
			t.Fatal("audit identifier changed")
		}
		ref := sha256.Sum256([]byte(codes[i]))
		want := contracts.Event{
			Schema: contracts.EventSchema, EventID: e.EventID, NodeID: present(start.Identity.NodeID),
			ObservedAt: unknown, ReceivedAt: "2026-08-01T01:02:03.1234Z", ClockQuality: "unknown",
			Provenance: contracts.Provenance{Format: "native", SourceID: present("syswarden.integrity"), OriginalSHA256: na},
			Subject:    contracts.Subject{Kind: "unknown", Address: na}, ObservationCode: present(codes[i]),
			Layer: na, Severity: unknown, PolicyRef: unknown, ActionRef: unknown, ControlRef: unknown,
			EvidenceRef: present(hex.EncodeToString(ref[:])),
			Context:     contracts.ContextReferences{Reputation: unknown, Trust: unknown, History: unknown, Attribution: unknown},
		}
		canonical, err := contracts.EncodeEvent(want)
		if err != nil || e != want || !bytes.Equal(record.Payload, canonical) {
			t.Fatal("unexpected audit fields or noncanonical payload", err)
		}
	}
}

func TestAuditEventIDScope(t *testing.T) {
	start := auditFixtureCursor()
	id := auditEventID(start)
	for _, change := range []func(*contracts.JournalCursor){
		func(c *contracts.JournalCursor) { c.JournalID = "another" },
		func(c *contracts.JournalCursor) { c.Identity.ClusterID = "another" },
		func(c *contracts.JournalCursor) { c.Identity.NodeID = "another" },
		func(c *contracts.JournalCursor) { c.Identity.Epoch = "another" },
		func(c *contracts.JournalCursor) { c.NextSequence++ },
		func(c *contracts.JournalCursor) { c.PreviousSHA256 = strings.Repeat("1", 64) },
	} {
		c := start
		change(&c)
		if got := auditEventID(c); got == id || got != auditEventID(c) || len(got) > contracts.MaxIdentifierBytes {
			t.Fatal("audit identifier is unstable, too long or unrelated to its journal position")
		}
	}
}

func TestAppendAuditRefusals(t *testing.T) {
	start := auditFixtureCursor()
	limits := journal.Limits{MaxBytes: contracts.MaxJournalScanBytes, MaxFrames: 1}
	s := auditFixtureSegment(t, start, limits)
	when := time.Date(2026, 8, 1, 1, 2, 3, 0, time.UTC)
	ref := sha256.Sum256([]byte("opaque reference"))
	const code = "baseline_rejected"
	refuse := func(seg *journal.Segment, at contracts.JournalCursor, stamp time.Time, decision string, want error) {
		t.Helper()
		got, err := appendAudit(seg, at, stamp, decision, ref)
		if !errors.Is(err, want) || got != (contracts.JournalCursor{}) {
			t.Fatal("audit failure lost its error or returned a cursor", err)
		}
	}
	refuse(nil, start, when, code, journal.ErrClosed)
	for _, decision := range []string{"", "baseline_approved ", "BASELINE_APPROVED", "baseline_approved\n", "baseline_other"} {
		refuse(s, start, when, decision, contracts.ErrInvalidJournalEvent)
	}
	refuse(s, start, time.Time{}, code, contracts.ErrInvalidDocument)
	bad := start
	bad.JournalID = strings.Repeat("a", contracts.MaxIdentifierBytes+1)
	refuse(s, bad, when, code, contracts.ErrInvalidJournalContext)
	if s.AppendAccounting().Attempts != 0 {
		t.Fatal("invalid input reached the writer")
	}
	next, err := appendAudit(s, start, when, code, ref)
	if err != nil {
		t.Fatal(err)
	}
	refuse(s, start, when, code, journal.ErrConflict)
	refuse(s, next, when, code, journal.ErrFull)
	snap, err := s.Freeze(next)
	if err != nil || snap.End != next || snap.Frames != 1 {
		t.Fatal("rejected append advanced history", err)
	}
	refuse(s, next, when, code, journal.ErrSealed)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	refuse(s, next, when, code, journal.ErrClosed)
	if a := s.AppendAccounting(); a != (journal.AppendAccounting{Attempts: 5, Acknowledged: 1, Conflicts: 1, Full: 1, Unavailable: 2}) {
		t.Fatal("audit attempts were lost or repeated", a)
	}
	refuse(auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1, MaxFrames: 1}), start, when, code, journal.ErrFull)
	exhausted := start
	exhausted.NextSequence = math.MaxUint64
	refuse(auditFixtureSegment(t, exhausted, limits), exhausted, when, code, contracts.ErrJournalSequenceLimit)
}
