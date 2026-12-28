package integrity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
	"syswarden-core/observation"
)

// Synthetic keys are distinct for each role and generation.
func replacementKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func signAuditCheckpoint(t *testing.T, cp contracts.JournalCheckpoint, key ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	raw, err := contracts.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := contracts.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	return raw, ed25519.Sign(key, msg)
}

func publishAuditFixture(t *testing.T, f *monitorFixture, anchor contracts.JournalCheckpointAnchor, end contracts.JournalCursor, inputs []AuditComparison, key ed25519.PrivateKey) AuditPublication {
	t.Helper()
	sequence := strconv.FormatUint(anchor.NextSequence, 10)
	trust := contracts.JournalCheckpointContext{
		Anchor: anchor,
		Authority: contracts.JournalCheckpointAuthority{
			Identity: end.Identity, JournalID: end.JournalID, KeyID: "journal.fixture." + sequence,
			PublicKey: key.Public().(ed25519.PublicKey), FirstSequence: anchor.NextSequence, LastSequence: anchor.NextSequence,
		},
	}
	return publishAuditWithTrust(t, f, trust, end, inputs, key)
}

func publishAuditWithTrust(t *testing.T, f *monitorFixture, trust contracts.JournalCheckpointContext, end contracts.JournalCursor, inputs []AuditComparison, key ed25519.PrivateKey) AuditPublication {
	t.Helper()
	anchor := trust.Anchor
	sequence := strconv.FormatUint(anchor.NextSequence, 10)
	if err := f.m.Close(); err != nil {
		t.Fatal(err)
	}
	snap, err := f.log.Freeze(end)
	if err != nil {
		t.Fatal(err)
	}
	position := func(c contracts.JournalCursor) contracts.JournalPosition {
		return contracts.JournalPosition{NextSequence: strconv.FormatUint(c.NextSequence, 10), PreviousSHA256: c.PreviousSHA256}
	}
	cp := contracts.JournalCheckpoint{
		Schema: contracts.JournalCheckpointSchema, CheckpointID: "checkpoint.fixture." + sequence, Sequence: sequence,
		KeyID: trust.Authority.KeyID, JournalID: end.JournalID, Identity: end.Identity,
		Start: position(snap.Start), End: position(end), PreviousCheckpointSHA256: anchor.PreviousSHA256,
		SegmentBytes: strconv.Itoa(snap.Bytes), RecordedAt: f.now.Format(time.RFC3339Nano), ClockQuality: "unknown",
	}
	raw, sig := signAuditCheckpoint(t, cp, key)
	pub, err := f.log.PublishCheckpoint(raw, sig, trust)
	if err != nil {
		t.Fatal(err)
	}
	return AuditPublication{
		Approval: f.record, Window: journal.PublishedWindow{Data: snap.Data, Checkpoint: raw, Signature: sig},
		Trust:       contracts.JournalExportContext{Source: trust, ExpectedNext: pub.Next, MaxBytes: snap.Bytes, MaxFrames: snap.Frames},
		Comparisons: inputs,
	}
}

func priorAuditFixture(t *testing.T) (*monitorFixture, AuditPublication) {
	t.Helper()
	f := newMonitorFixture(t, 16)
	first := f.scan(t, nil)
	f.now = f.now.Add(time.Second)
	captureWrite(t, f.files, "monitored.conf", []byte("synthetic package change"))
	f.hints(t, Hints{Dirty: true}, nil)
	drift := f.scan(t, nil)
	proof := packageFixture(t, f.auth.Scope, drift.Head, drift.ObservationSHA256, f.now, "rpm")
	f.hints(t, Hints{Dirty: true}, nil)
	explained := f.scan(t, proof)
	f.now = f.now.Add(time.Second)
	f.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := f.m.Reconcile(ctx, first.Head, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete || !gap.Hints.Overflow {
		t.Fatal("expected an interrupted final scan", err)
	}
	start := contracts.JournalCheckpointAnchor{Cursor: auditFixtureCursor(), NextSequence: 1, PreviousSHA256: strings.Repeat("0", 64)}
	inputs := []AuditComparison{
		{Sequence: 4, Files: first.PrivateFiles()}, {Sequence: 5, Files: drift.PrivateFiles()},
		{Sequence: 6, Files: explained.PrivateFiles(), Package: proof},
	}
	return f, publishAuditFixture(t, f, start, gap.Cursor, inputs, replacementKey(0x41))
}

func nextAuditFixture(t *testing.T, f *monitorFixture, previous AuditPublication, operator ed25519.PrivateKey) AuditPublication {
	t.Helper()
	anchor := previous.Trust.ExpectedNext
	before := previous.Approval.Expected
	auth := f.auth
	auth.KeyID, auth.PublicKey = "rotated.fixture", operator.Public().(ed25519.PublicKey)
	auth.FirstGeneration, auth.LastGeneration = 2, 2
	log := auditFixtureSegment(t, anchor.Cursor, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 8})
	session, err := NewSession(auth, before, log, anchor.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	session.state.now = func() time.Time { return f.now }
	doc, err := session.Propose(t.Context(), f.dir, auth)
	if err != nil {
		t.Fatal(err)
	}
	message, err := SigningMessage(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(operator, message)
	head, err := session.Approve(t.Context(), f.dir, doc, sig, auth)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := session.Current()
	if err != nil {
		t.Fatal(err)
	}
	next := &monitorFixture{
		approvalFixture: &approvalFixture{dir: f.dir, log: log, auth: auth, now: f.now},
		record:          BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head},
	}
	next.restart(t, cursor)
	match := next.scan(t, nil)
	inputs := []AuditComparison{{Sequence: match.Cursor.NextSequence - 1, Files: match.PrivateFiles()}}
	return publishAuditFixture(t, next, anchor, match.Cursor, inputs, replacementKey(0x43))
}

func refuseReplacement(t *testing.T, before, after AuditPublication) {
	t.Helper()
	if got, err := VerifyReplacementAudit(before, after); err == nil || !reflect.DeepEqual(got, ReplacementAudit{}) {
		t.Fatal("unverified pair released a partial review")
	}
}

func TestReplacementAuditRequiresIndependentApproval(t *testing.T) {
	f, before := priorAuditFixture(t)
	key := replacementKey(0x42)
	after := nextAuditFixture(t, f, before, key)
	if _, err := VerifyReplacementAudit(before, after); err != nil {
		t.Fatal("independent key rotation refused", err)
	}
	other := before
	other.Approval.Expected.RecordSHA256 = fingerprint([]byte("other approved history"))
	fork := nextAuditFixture(t, f, other, key)
	// Each second window is signed and internally consistent. Neither an
	// unrelated predecessor nor a key borrowed from another role qualifies.
	for _, invalid := range []AuditPublication{
		fork, nextAuditFixture(t, f, before, packageFixtureKey()), nextAuditFixture(t, f, before, replacementKey(0x41)),
	} {
		if _, _, err := invalid.verify(time.Time{}); err != nil {
			t.Fatal("invalid positive control", err)
		}
		refuseReplacement(t, before, invalid)
	}
	replayed := after
	replayed.Approval.Signature = before.Approval.Signature
	refuseReplacement(t, before, replayed)
	f.now = f.now.Add(-time.Nanosecond)
	early := nextAuditFixture(t, f, before, key)
	if _, _, err := early.verify(time.Time{}); err != nil {
		t.Fatal("invalid clock control", err)
	}
	refuseReplacement(t, before, early)
}

func TestReplacementAuditRetainsDriftAndInterruptedScans(t *testing.T) {
	f, before := priorAuditFixture(t)
	after := nextAuditFixture(t, f, before, replacementKey(0x42))
	review, err := VerifyReplacementAudit(before, after)
	if err != nil {
		t.Fatal(err)
	}
	old, current := review.Reports()
	if old.Generation != 1 || old.Drifts != 2 || old.Attributed != 1 || !slices.Equal(old.Scans, []ScanReport{
		{Sequence: 4, Stale: true, Complete: true}, {Sequence: 5, Complete: true}, {Sequence: 6, Complete: true},
		{Sequence: 10, Overflow: true, Invalidated: true, ScanOnly: true},
	}) || current.Generation != 2 || current.Drifts != 0 || current.Attributed != 0 ||
		!slices.Equal(current.Scans, []ScanReport{{Sequence: 14, Stale: true, Complete: true}}) {
		t.Fatal("replacement hid drift or a scan interruption")
	}
	for _, v := range []any{review, old, current, before, after} {
		if data, err := json.Marshal(v); err != nil || string(data) != "{}" {
			t.Fatal("serialized private history")
		}
	}
	before.Comparisons[2].Package = nil
	without, err := VerifyReplacementAudit(before, after)
	old, _ = without.Reports()
	if err != nil || old.Attributed != 0 || old.Drifts != 2 {
		t.Fatal("missing proof concealed drift or claimed attribution", err)
	}
	before.Comparisons[2].Package = packageFixture(t, f.auth.Scope, before.Approval.Expected, fingerprint([]byte("other")), f.now, "rpm")
	refuseReplacement(t, before, after)
}

func TestReplacementAuditPreservesNativeGaps(t *testing.T) {
	f, before := priorAuditFixture(t)
	after := nextAuditFixture(t, f, before, replacementKey(0x42))
	review, err := VerifyReplacementAudit(before, after)
	if err != nil {
		t.Fatal(err)
	}
	old, current := review.Reports()
	clear(old.Scans)
	clear(current.Scans)
	clear(before.Window.Data)
	sources := observation.NativeSources{
		Logs: observation.NativeUnknown, Audit: observation.NativeUnavailable, Filtering: observation.NativeObserved,
		Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
	}
	want := sources
	want.Notifications, want.Reconciliation = observation.NativeDegraded, observation.NativeDegraded
	a := observation.Assess(observation.Request{}, sources)
	for _, assessment := range []observation.Assessment{
		a, {Disposition: observation.Deferred, ReducedCoverage: true, Native: sources,
			Capabilities: observation.CapabilitiesMatched, Metadata: observation.BTFMatched},
	} {
		if d, n, ok := review.FileCoverage(assessment); !ok || d != assessment.Disposition || n != want {
			t.Fatal("a clean replacement or edited display erased a gap")
		}
	}
	if d, n, ok := (ReplacementAudit{}).FileCoverage(a); ok || d != "" || n != (observation.NativeSources{}) {
		t.Fatal("absent history released coverage")
	}
	a.ReducedCoverage = false
	if d, n, ok := review.FileCoverage(a); ok || d != "" || n != (observation.NativeSources{}) {
		t.Fatal("invalid optional assessment released coverage")
	}
}

func TestReplacementAuditRejectsCheckpointForks(t *testing.T) {
	f, before := priorAuditFixture(t)
	after := nextAuditFixture(t, f, before, replacementKey(0x42))
	// Sign a second checkpoint for the same frames, with a different
	// predecessor checkpoint digest but an identical event cursor.
	fork := after
	cp, err := contracts.DecodeJournalCheckpoint(fork.Window.Checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	cp.PreviousCheckpointSHA256 = fingerprint([]byte("alternate checkpoint"))
	fork.Trust.Source.Anchor.PreviousSHA256 = cp.PreviousCheckpointSHA256
	fork.Window.Checkpoint, fork.Window.Signature = signAuditCheckpoint(t, cp, replacementKey(0x43))
	_, next, err := contracts.ReadAuthenticatedJournalSegment(fork.Window.Data, fork.Window.Checkpoint, fork.Window.Signature,
		fork.Trust.Source, fork.Trust.MaxBytes, fork.Trust.MaxFrames)
	if err != nil || next.Cursor != after.Trust.ExpectedNext.Cursor || next == after.Trust.ExpectedNext {
		t.Fatal("invalid signed fork control", err)
	}
	fork.Trust.ExpectedNext = next
	refuseReplacement(t, before, fork)
	refuseReplacement(t, after, before)
	refuseReplacement(t, before, before)
	for _, change := range []func(*AuditPublication){
		func(p *AuditPublication) { p.Trust.MaxFrames-- },
		func(p *AuditPublication) { p.Trust.MaxBytes-- },
		func(p *AuditPublication) { p.Window.Data = p.Window.Data[:len(p.Window.Data)-1] },
		func(p *AuditPublication) { p.Window.Signature = before.Window.Signature },
		func(p *AuditPublication) {
			p.Trust.ExpectedNext.PreviousSHA256 = before.Trust.ExpectedNext.PreviousSHA256
		},
		func(p *AuditPublication) { p.Comparisons = nil },
		func(p *AuditPublication) { p.Comparisons = append(slices.Clone(p.Comparisons), p.Comparisons[0]) },
		func(p *AuditPublication) { p.Comparisons = make([]AuditComparison, MaxAuditScans+1) },
	} {
		tampered := after
		change(&tampered)
		refuseReplacement(t, before, tampered)
	}
	if _, err := VerifyReplacementAudit(before, after); err != nil {
		t.Fatal("refusal damaged the valid pair", err)
	}
	before.Window.Data = bytes.Clone(before.Window.Data)
	before.Window.Data[len(before.Window.Data)-1] ^= 1
	refuseReplacement(t, before, after)
}
