package cloudflare

import (
	"bytes"
	"crypto/ed25519"
	"strconv"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestCloudflareReplayBindsExactExportAndAuthenticatedWindow(t *testing.T) {
	input := sample + sample + strings.Replace(sample, "192.0.2.1", "2001:db8::1", 1)
	b, err := Read(strings.NewReader(input), selected())
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 1, 2, 13, 0, 1, 0, time.UTC)
	zero := strings.Repeat("0", 64)
	id := v5.NodeIdentity{ClusterID: "lab", NodeID: "receiver", Epoch: "first"}
	start := v5.JournalCursor{JournalID: "evidence", Identity: id, NextSequence: 1, PreviousSHA256: zero}
	data, end, err := b.Segment(start, "scope", when)
	if err != nil || end.NextSequence != 3 || bytes.Contains(data, []byte("shop.example.org")) || bytes.Contains(data, []byte("0123456789abcdef")) {
		t.Fatal("incorrect frame count or provenance", err)
	}
	ev := b.rows[0].envelope("receiver", "input", when)
	if ev.ActionRef.State != v5.Unavailable || ev.PolicyRef.State != v5.Unavailable || ev.ControlRef.State != v5.Unavailable || ev.ObservationCode.Value != "cloudflare.final.block" || ev.Layer.Value != "L7" {
		t.Fatal("request block acquired local authority")
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pos := func(c v5.JournalCursor) v5.JournalPosition {
		return v5.JournalPosition{NextSequence: strconv.FormatUint(c.NextSequence, 10), PreviousSHA256: c.PreviousSHA256}
	}
	cp := v5.JournalCheckpoint{Schema: v5.JournalCheckpointSchema, CheckpointID: "export", Sequence: "1", KeyID: "archive", JournalID: start.JournalID, Identity: id, PreviousCheckpointSHA256: zero, Start: pos(start), End: pos(end), SegmentBytes: strconv.Itoa(len(data)), RecordedAt: "2026-01-02T13:00:02Z", ClockQuality: "unknown"}
	sign := func() ([]byte, []byte, Recovery) {
		doc, err := v5.EncodeJournalCheckpoint(cp)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := v5.JournalCheckpointSigningMessage(cp)
		if err != nil {
			t.Fatal(err)
		}
		pins := Recovery{Account: "scope", ExportSHA256: digest([]byte(input)), Received: when, Context: v5.JournalCheckpointContext{
			Anchor:    v5.JournalCheckpointAnchor{Cursor: start, NextSequence: 1, PreviousSHA256: zero},
			Authority: v5.JournalCheckpointAuthority{JournalID: start.JournalID, Identity: id, KeyID: cp.KeyID, PublicKey: pub, FirstSequence: 1, LastSequence: 1}},
			Expected: v5.JournalCheckpointAnchor{Cursor: end, NextSequence: 2, PreviousSHA256: digest(doc)}}
		return doc, ed25519.Sign(priv, msg), pins
	}
	doc, sig, pins := sign()
	if got, e := b.Recover(data, doc, sig, pins); e != nil || got != b.Summary() {
		t.Fatal("recovery failed", e)
	}
	refuse := func(batch Batch, frames, checkpoint, signature []byte, r Recovery) {
		t.Helper()
		if got, e := batch.Recover(frames, checkpoint, signature, r); e == nil || got != (Summary{}) {
			t.Fatal("unverified recovery")
		}
	}
	for _, change := range []func(*Recovery){
		func(p *Recovery) { p.Account = "other" }, func(p *Recovery) { p.Received = p.Received.Add(time.Nanosecond) },
		func(p *Recovery) { p.Context.Anchor.Cursor.Identity.Epoch = "later" }, func(p *Recovery) { p.Expected.NextSequence++ },
		func(p *Recovery) { p.Context.Authority.KeyID = "other" }, func(p *Recovery) { p.Expected.Cursor.NextSequence++ },
	} {
		q := pins
		change(&q)
		refuse(b, data, doc, sig, q)
	}
	fewer, err := Read(strings.NewReader(strings.TrimPrefix(input, sample)), selected())
	if err != nil {
		t.Fatal(err)
	}
	replayed, _, err := fewer.Segment(start, "scope", when)
	if err != nil || !bytes.Equal(replayed, data) {
		t.Fatal("fixture no longer isolates delivery binding")
	}
	refuse(fewer, data, doc, sig, pins)
	refuse(b, data[:len(data)-1], doc, sig, pins)
	bad := bytes.Clone(sig)
	bad[0] ^= 1
	refuse(b, data, doc, bad, pins)
	cp.RecordedAt = "2026-01-02T13:00:00Z"
	doc, sig, pins = sign()
	refuse(b, data, doc, sig, pins)
}
