package integrity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

func TestIntegrityRetainedApprovalAndAudit(t *testing.T) {
	// Give this test a dedicated publication directory so it can close and
	// reopen the retained history without taking a path from the proposal.
	_, dir := auditDirectory(t)
	start := auditFixtureCursor()
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 8}
	log, err := journal.CreateSegment(dir, auditSegmentName, start, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	f := approvalWithLog(t, log)
	doc, sig := f.proposal(t)
	rejected := bytes.Clone(sig)
	rejected[0] ^= 1
	if _, err = f.session.Approve(t.Context(), f.dir, doc, rejected, f.auth); !errors.Is(err, ErrApproval) {
		t.Fatal("invalid operator signature accepted", err)
	}
	doc, sig = f.proposal(t)
	head, err := f.session.Approve(t.Context(), f.dir, doc, sig, f.auth)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := f.session.Current()
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := log.Freeze(cursor)
	if err != nil {
		t.Fatal(err)
	}

	// A separate synthetic key signs the WP03 checkpoint.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))
	ctx := contracts.JournalCheckpointContext{
		Anchor: contracts.JournalCheckpointAnchor{Cursor: start, NextSequence: 1, PreviousSHA256: strings.Repeat("0", 64)},
		Authority: contracts.JournalCheckpointAuthority{JournalID: start.JournalID, Identity: start.Identity,
			KeyID: "journal.key.fixture", PublicKey: key.Public().(ed25519.PublicKey), FirstSequence: 1, LastSequence: 1},
	}
	cp := contracts.JournalCheckpoint{
		Schema: contracts.JournalCheckpointSchema, CheckpointID: "journal.checkpoint.fixture", Sequence: "1",
		KeyID: ctx.Authority.KeyID, JournalID: start.JournalID, Identity: start.Identity, PreviousCheckpointSHA256: ctx.Anchor.PreviousSHA256,
		Start:        contracts.JournalPosition{NextSequence: "1", PreviousSHA256: start.PreviousSHA256},
		End:          contracts.JournalPosition{NextSequence: strconv.FormatUint(cursor.NextSequence, 10), PreviousSHA256: cursor.PreviousSHA256},
		SegmentBytes: strconv.Itoa(frozen.Bytes), RecordedAt: "2026-01-02T03:04:06Z", ClockQuality: "unknown",
	}
	raw, err := contracts.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := contracts.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	checkpointSig := ed25519.Sign(key, msg)
	pub, err := log.PublishCheckpoint(raw, checkpointSig, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	// Simulate separately protected anchors, then verify both layers again.
	reader, err := journal.OpenPublishedSegment(dir, auditSegmentName, ctx, limits)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := reader.Snapshot()
	if err = errors.Join(err, reader.Close()); err != nil {
		t.Fatal(err)
	}
	scan, next, err := contracts.ReadAuthenticatedJournalSegment(snap.Data, raw, checkpointSig, ctx, limits.MaxBytes, limits.MaxFrames)
	if err != nil || next != pub.Next || len(scan.Records) != 4 {
		t.Fatal("incomplete audit after reopening", err)
	}
	for index, code := range []string{"baseline_proposed", "baseline_rejected", "baseline_proposed", "baseline_approved"} {
		e, err := contracts.DecodeEvent(scan.Records[index].Payload)
		if err != nil || e.ObservationCode.Value != code {
			t.Fatal("wrong audit decision", index, err)
		}
		if index == 3 && e.EvidenceRef.Value != head.RecordSHA256 {
			t.Fatal("lost signed record reference")
		}
	}
	if _, err = VerifyBaseline(doc, sig, f.auth, f.before, head); err != nil {
		t.Fatal(err)
	}
	// The first attempt failed. Only the exact second proposal and
	// approval from the authenticated publication can start a review.
	record := BaselineRecord{Document: doc, Signature: sig, Authority: f.auth, Before: f.before, Expected: head}
	before := start
	before.NextSequence += 2
	before.PreviousSHA256 = scan.Records[1].FrameSHA256
	if _, err := VerifyBaselineAudit(record, before, cursor, snap.Data[scan.Records[2].Offset:]); err != nil {
		t.Fatal("reopened approval did not match its signed record", err)
	}
	if _, err := VerifyBaselineAudit(record, start, before, snap.Data[:scan.Records[2].Offset]); err == nil {
		t.Fatal("earlier refused proposal started a historical review")
	}
	trust := contracts.JournalExportContext{Source: ctx, ExpectedNext: next, MaxBytes: limits.MaxBytes, MaxFrames: limits.MaxFrames}
	receipt, err := journal.ExportPublishedSegment(dir, auditSegmentName, trust)
	if err != nil || !json.Valid(receipt) || contracts.VerifyJournalExport(receipt, snap.Data, raw, checkpointSig, trust) != nil {
		t.Fatal("redacted audit export did not verify", err)
	}
	if bytes.Contains(receipt, []byte("monitored.conf")) || bytes.Contains(receipt, []byte(head.RecordSHA256)) {
		t.Fatal("private integrity detail leaked into receipt")
	}
}
