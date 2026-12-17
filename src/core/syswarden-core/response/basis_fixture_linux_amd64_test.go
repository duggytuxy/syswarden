package response

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"strconv"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/journal"
)

func journalBasis(t *testing.T) incident.ResponseBasis {
	t.Helper()
	return journalBasisAt(t, "")
}

func journalBasisAt(t *testing.T, recorded string) incident.ResponseBasis {
	t.Helper()
	payload, err := os.ReadFile("../contracts/v5/testdata/native-ip.json")
	if err != nil {
		t.Fatal(err)
	}
	payload = bytes.TrimSuffix(payload, []byte("\n"))
	event, err := v5.DecodeEvent(payload)
	if err != nil {
		t.Fatal(err)
	}
	eventHash, err := v5.DecisionEventSHA256(event)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../contracts/v5/testdata/decision-block.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	decision, err := v5.DecodePolicyDecision(raw)
	if err != nil {
		t.Fatal(err)
	}
	record := v5.ResolvedIncidentRecord{Schema: v5.PolicyDecisionSchema, Identity: decision.Identity, Data: raw}
	ref, err := v5.IncidentRecordReferenceFromJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	// The policy digest includes the fixture's final newline.
	policy, err := os.ReadFile("../contracts/v5/testdata/decision-policy-input.txt")
	if err != nil {
		t.Fatal(err)
	}
	pair := incident.EvaluationPin{
		Event:    v5.IncidentRecordReference{Schema: v5.EventSchema, RecordID: event.EventID.Value, SHA256: eventHash},
		Decision: ref, PolicyRef: "policy.fixture.1", PolicySHA256: fingerprint(policy),
	}

	const name = "segment-0123456789abcdef0123456789abcdef.swj"
	dir := privateDir(t, "")
	zero := strings.Repeat("0", 64)
	start := v5.JournalCursor{JournalID: "journal.fixture.1", Identity: decision.Identity, NextSequence: 1, PreviousSHA256: zero}
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 1}
	segment, err := journal.CreateSegment(dir, name, start, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := segment.Close(); err != nil {
			t.Error(err)
		}
	}()
	receipt, err := segment.Append(start, payload)
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := segment.Freeze(receipt.End)
	if err != nil {
		t.Fatal(err)
	}
	public, private := testKey(t)
	source := v5.JournalCheckpointContext{
		Anchor: v5.JournalCheckpointAnchor{Cursor: start, NextSequence: 1, PreviousSHA256: zero},
		Authority: v5.JournalCheckpointAuthority{JournalID: start.JournalID, Identity: start.Identity,
			KeyID: "key.fixture.1", PublicKey: public, FirstSequence: 1, LastSequence: 1},
	}
	cp := v5.JournalCheckpoint{
		Schema: v5.JournalCheckpointSchema, CheckpointID: "checkpoint.fixture.1", Sequence: "1", KeyID: source.Authority.KeyID,
		JournalID: start.JournalID, Identity: start.Identity, PreviousCheckpointSHA256: zero,
		Start:        v5.JournalPosition{NextSequence: "1", PreviousSHA256: zero},
		End:          v5.JournalPosition{NextSequence: "2", PreviousSHA256: frozen.End.PreviousSHA256},
		SegmentBytes: strconv.Itoa(len(frozen.Data)), RecordedAt: decision.EvaluatedAt, ClockQuality: decision.ClockQuality,
	}
	if recorded != "" {
		cp.RecordedAt = recorded
	}
	encoded, err := v5.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	message, err := v5.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	published, err := segment.PublishCheckpoint(encoded, ed25519.Sign(private, message), source)
	if err != nil {
		t.Fatal(err)
	}
	return incident.ResponseBasis{
		Directory: dir, Name: name,
		Trust:                 v5.JournalExportContext{Source: source, ExpectedNext: published.Next, MaxBytes: limits.MaxBytes, MaxFrames: limits.MaxFrames},
		RequiredNativeSources: []string{event.Provenance.SourceID.Value, "sensor.missing"},
		Selected:              pair, Evaluations: []incident.EvaluationPin{pair}, Records: []v5.ResolvedIncidentRecord{record},
	}
}

func TestJournalBasisRejectsTruncationWithoutRepair(t *testing.T) {
	basis := journalBasis(t)
	view, digest, err := basis.Replay()
	if err != nil || !nonzeroPin(digest) || !view.Bound || !view.Degraded || view.MissingSources != 1 ||
		view.Evaluations != 1 || view.Unbound != 0 || view.MissingClaims != 0 || view.Contradicting != 0 ||
		view.Verdict != (v5.Field{State: v5.Present, Value: "block"}) || view.DecisionSeverity != (v5.Field{State: v5.Present, Value: "high"}) {
		t.Fatal("unexpected signed response history", err)
	}

	root, err := os.OpenRoot(basis.Directory.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	read := func(name string) []byte {
		t.Helper()
		data, err := root.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	checkpoint := read(basis.Name + ".checkpoint")
	data := read(basis.Name)
	truncated := data[:len(data)-1]
	if err := root.WriteFile(basis.Name, truncated, 0600); err != nil {
		t.Fatal(err)
	}
	if got, hash, err := basis.Replay(); err == nil || hash != "" || got != (incident.AlertExplanation{}) {
		t.Fatal("truncated journal released a response basis")
	}
	if !bytes.Equal(read(basis.Name), truncated) || !bytes.Equal(read(basis.Name+".checkpoint"), checkpoint) {
		t.Fatal("failed replay changed the stored publication")
	}
}
