package response

import (
	"crypto/ed25519"
	"strconv"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/barracuda"
)

// Build a separately signed successor from its own original export bytes.
// Reopen both windows without sharing a receiver or a live writer.
func successorWindow(t *testing.T, first barracudaFixture, wire string) (barracuda.History, v5.JournalCheckpointAnchor) {
	t.Helper()
	next := successorFixture(t, first, wire)
	return next.review.History, next.pins.Expected
}

func successorFixture(t *testing.T, first barracudaFixture, wire string) barracudaFixture {
	t.Helper()
	pair, err := barracuda.ReadPair(strings.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	start := first.pins.Expected
	data, end, err := pair.Segment(start.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := v5.DecodeJournalCheckpoint(first.checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	cp.CheckpointID = "next-export-pair"
	cp.Sequence = "2"
	cp.Start = cp.End
	cp.PreviousCheckpointSHA256 = start.PreviousSHA256
	cp.End = v5.JournalPosition{NextSequence: strconv.FormatUint(end.NextSequence, 10), PreviousSHA256: end.PreviousSHA256}
	cp.RecordedAt = "2026-01-02T13:00:10Z"
	cp.SegmentBytes = strconv.Itoa(len(data))
	cp.KeyID = "next-archive"
	doc, err := v5.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := v5.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	pins := first.pins
	pins.Context.Anchor = start
	pins.Context.Authority = v5.JournalCheckpointAuthority{JournalID: end.JournalID, Identity: end.Identity, KeyID: cp.KeyID, PublicKey: pub, FirstSequence: 2, LastSequence: 2}
	pins.InputSHA256 = fingerprint([]byte(wire))
	pins.Expected = v5.JournalCheckpointAnchor{Cursor: end, NextSequence: 3, PreviousSHA256: fingerprint(doc)}
	sig := ed25519.Sign(key, msg)
	h, err := pair.Recover(data, doc, sig, pins)
	if err != nil {
		t.Fatal(err)
	}
	return barracudaFixture{wire: wire, data: data, checkpoint: doc, signature: sig, pins: pins, review: BarracudaReview{History: h}}
}

func TestBarracudaReplayPinsWholeHistory(t *testing.T) {
	f := makeBarracudaFixture(t, false)
	from := f.pins.Context.Anchor
	part := f.review.History
	wire := strings.NewReplacer("T13:00:01Z", "T13:00:06Z", "T13:00:04Z", "T13:00:09Z").Replace(f.wire)
	next, end := successorWindow(t, f, wire)
	counts, err := barracuda.ReadReplay(strings.NewReader(f.wire + wire))
	if err != nil {
		t.Fatal(err)
	}
	report, err := v5.EncodeBarracudaReplay(counts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := barracuda.VerifyReplay(report, from, end, part, next); err != nil {
		t.Fatal(err)
	}
	refuse := func(data []byte, start, last v5.JournalCheckpointAnchor, parts ...barracuda.History) {
		t.Helper()
		index, err := barracuda.VerifyReplay(data, start, last, parts...)
		if err == nil {
			t.Fatal("accepted incomplete or unrelated windows")
		}
		if _, err = index.Correlate(f.review.Lock); err == nil {
			t.Fatal("returned a partial index")
		}
	}
	refuse(report, from, end)
	refuse(report, from, end, part)
	refuse(report, from, end, next, part)
	refuse(report, from, end, part, barracuda.History{})
	refuse(report, from, f.pins.Expected, part, next)
	refuse(report, f.pins.Expected, end, part, next)
	refuse(report[:len(report)-1], from, end, part, next)
	counts.Clients++
	altered, err := v5.EncodeBarracudaReplay(counts)
	if err != nil {
		t.Fatal(err)
	}
	refuse(altered, from, end, part, next)
	// Equal public totals cannot establish continuity with a different predecessor.
	other := makeBarracudaFixture(t, true)
	different, otherEnd := successorWindow(t, other, wire)
	refuse(report, from, otherEnd, part, different)
	premature, earlyEnd := successorWindow(t, f, strings.Replace(wire, "T13:00:06Z", "T13:00:04.5Z", 1))
	refuse(report, from, earlyEnd, part, premature)
	collision, collisionEnd := successorWindow(t, f, strings.ReplaceAll(wire, "Locked", "None"))
	refuse(report, from, collisionEnd, part, collision)
}

func TestBarracudaReplayKeepsOriginalReceiptAndDeadline(t *testing.T) {
	first := makeBarracudaFixture(t, true)
	// A repeated report arrives with a new, distinct record in the second pair.
	second := makeBarracudaFixture(t, false)
	wire := strings.NewReplacer("T13:00:01Z", "T13:00:06Z", "T13:00:04Z", "T13:00:09Z").Replace(second.wire)
	next, end := successorWindow(t, first, wire)
	counts, err := barracuda.ReadReplay(strings.NewReader(first.wire + wire))
	if err != nil || counts.Returning != 1 {
		t.Fatal("expected a separate new report for the same client", err)
	}
	report, err := v5.EncodeBarracudaReplay(counts)
	if err != nil {
		t.Fatal(err)
	}
	windows := []barracuda.History{first.review.History, next}
	idx, err := barracuda.VerifyReplay(report, first.pins.Context.Anchor, end, windows...)
	if err != nil {
		t.Fatal(err)
	}
	windows[0] = next
	lock := first.review.Lock
	record, err := idx.Correlate(lock)
	if err != nil || record.Ref != first.review.Event || record.CheckpointSHA256 != first.pins.Expected.PreviousSHA256 ||
		record.InputSHA256 != first.pins.InputSHA256 || record.ReceivedAt.Format(time.RFC3339Nano) != "2026-01-02T13:00:01Z" {
		t.Fatal("lost the original evidence", err)
	}
	for _, elapsed := range []time.Duration{time.Minute, 5 * time.Minute} {
		got, err := record.Match.Review(lock.At.Add(elapsed), 600, first.review.Targets, first.review.Coverage)
		if err != nil || !got.Deadline.Equal(lock.At.Add(10*time.Minute)) || got.RemainingSeconds != 600-int64(elapsed/time.Second) {
			t.Fatal("replay restarted the original policy window", err)
		}
	}
	lock.LogID = "row-2"
	if _, err := idx.Correlate(lock); err == nil {
		t.Fatal("unrelated lock accepted")
	}
	lock.At = lock.At.Add(2 * time.Second)
	lock.PayloadSHA256 = fingerprint([]byte("swb1|2026-01-02 13:00:02.001 +0000|WF|shop|row-2|" + lock.Client.String() + "|DENY|Locked|rule-7"))
	later, err := idx.Correlate(lock)
	if err != nil || later.CheckpointSHA256 != end.PreviousSHA256 || later.Ref == record.Ref || later.ReceivedAt.Format(time.RFC3339Nano) != "2026-01-02T13:00:09Z" {
		t.Fatal("new lock did not resolve to the later evidence", err)
	}
}
