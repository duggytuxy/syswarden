package alertview

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
)

type alertCase struct {
	grant   AlertGrant
	fleet   v5.FleetStateView
	inputs  []Input
	history incident.Input
}

// Only the test fixture derives expected grants from its synthetic records.
func signedAlert(t *testing.T) alertCase {
	t.Helper()
	in := native(t)
	raw, err := os.ReadFile("../contracts/v5/testdata/decision-block.json")
	if err != nil {
		t.Fatal(err)
	}
	decision, err := v5.DecodePolicyDecision(bytes.TrimSpace(raw))
	if err != nil {
		t.Fatal(err)
	}
	in.Identity = decision.Identity
	document := v5.ResolvedIncidentRecord{Schema: v5.PolicyDecisionSchema, Identity: in.Identity, Data: bytes.TrimSpace(raw)}
	ref, err := v5.IncidentRecordReferenceFromJSON(document)
	if err != nil {
		t.Fatal(err)
	}
	pair := incident.EvaluationPin{
		Event:    v5.IncidentRecordReference{Schema: v5.EventSchema, RecordID: decision.Input.EventID, SHA256: decision.Input.EventSHA256},
		Decision: ref, PolicyRef: decision.PolicyRef.Value, PolicySHA256: decision.PolicySHA256.Value,
	}
	payload, err := v5.EncodeEvent(in.Event)
	if err != nil {
		t.Fatal(err)
	}
	zero := strings.Repeat("0", 64)
	start := v5.JournalCursor{JournalID: "journal.fixture.1", Identity: in.Identity, NextSequence: 1, PreviousSHA256: zero}
	data, end, err := v5.EncodeEventJournalFrame(payload, start)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx := v5.JournalCheckpointContext{
		Anchor:    v5.JournalCheckpointAnchor{Cursor: start, NextSequence: 1, PreviousSHA256: zero},
		Authority: v5.JournalCheckpointAuthority{JournalID: start.JournalID, Identity: in.Identity, KeyID: "fixture", PublicKey: public, FirstSequence: 1, LastSequence: 1},
	}
	cp := v5.JournalCheckpoint{
		Schema: v5.JournalCheckpointSchema, CheckpointID: "checkpoint", Sequence: "1", KeyID: ctx.Authority.KeyID,
		JournalID: start.JournalID, Identity: in.Identity, PreviousCheckpointSHA256: zero,
		Start:        v5.JournalPosition{NextSequence: "1", PreviousSHA256: zero},
		End:          v5.JournalPosition{NextSequence: "2", PreviousSHA256: end.PreviousSHA256},
		SegmentBytes: strconv.Itoa(len(data)), RecordedAt: instant.Format(time.RFC3339), ClockQuality: "unknown",
	}
	encoded, err := v5.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	message, err := v5.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(encoded)
	anchor := v5.JournalCheckpointAnchor{Cursor: end, NextSequence: 2, PreviousSHA256: hex.EncodeToString(sum[:])}
	history := incident.Input{Identity: in.Identity, Segment: incident.Segment{
		Data: data, Checkpoint: encoded, Signature: ed25519.Sign(private, message), Context: ctx, Expected: anchor,
	}, RequiredNativeSources: []string{in.Event.Provenance.SourceID.Value}, Evaluations: []incident.EvaluationPin{pair}, Records: []v5.ResolvedIncidentRecord{document}}
	page, fleet := selection(t, fleetFixture(t, in.Identity), "needs_classification", in, in)
	grant := AlertGrant{Page: page, Identity: in.Identity, ScopeSHA256: strings.Repeat("a", 64), Revision: 1, CheckpointSHA256: anchor.PreviousSHA256, Evaluation: pair}
	return alertCase{grant, fleet, []Input{in, in}, history}
}

func (c alertCase) read() ([]byte, error) {
	return ReadAlert(func() (AlertGrant, error) { return c.grant, nil }, c.fleet, c.inputs, c.history)
}

func TestReadAlertSignedReview(t *testing.T) {
	c := signedAlert(t)
	want, err := os.ReadFile("../../../../testdata/contracts/v5-alert-history.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		got, err := c.read()
		if err != nil || !bytes.Equal(append(got, '\n'), want) {
			t.Fatal("selected explanation differs from the shared frame", err)
		}
		for _, value := range []string{c.inputs[0].Event.Subject.Address.Value, c.inputs[0].Event.ObservationCode.Value,
			c.inputs[0].Event.Provenance.SourceID.Value, c.grant.Evaluation.Decision.RecordID, c.grant.Evaluation.PolicyRef,
			c.grant.Evaluation.PolicySHA256, c.grant.CheckpointSHA256} {
			if bytes.Contains(got, []byte(value)) {
				t.Fatal("withheld information in review")
			}
		}
		c.inputs = c.inputs[:1]
	}
	c.history.Records = nil
	got, err := c.read()
	if err != nil || !bytes.Contains(got, []byte("Intent missing / severity missing / inputs unbound")) ||
		!bytes.Contains(got, []byte("Evaluations 1 / unbound 1")) || bytes.Contains(got, []byte("block")) {
		t.Fatal("absent decision established intent", err)
	}
}

func TestReadAlertRejectsMismatchedHistory(t *testing.T) {
	for name, change := range map[string]func(*alertCase){
		"wrong scope":        func(c *alertCase) { c.grant.ScopeSHA256 = strings.Repeat("0", 64) },
		"no revision":        func(c *alertCase) { c.grant.Revision = 0 },
		"other epoch":        func(c *alertCase) { c.grant.Identity.Epoch = "later" },
		"other node":         func(c *alertCase) { c.history.Identity.NodeID = "other" },
		"expired":            func(c *alertCase) { c.grant.Page.ValidUntil = instant },
		"stale assessment":   func(c *alertCase) { c.grant.Page.Now = instant.Add(time.Second) },
		"changed retry":      func(c *alertCase) { c.inputs[1].Event.Subject.Address.Value = "192.0.2.19" },
		"different decision": func(c *alertCase) { c.grant.Evaluation.Decision.SHA256 = strings.Repeat("a", 64) },
		"wrong checkpoint":   func(c *alertCase) { c.grant.CheckpointSHA256 = strings.Repeat("a", 64) },
		"unsigned":           func(c *alertCase) { c.history.Segment.Signature = nil },
		"empty page":         func(c *alertCase) { c.inputs = nil; c.grant.Page.Pins = nil },
		"different page":     func(c *alertCase) { c.grant.Page.Selection.SHA256 = strings.Repeat("a", 64) },
		"different history": func(c *alertCase) {
			c.inputs[0].Event.Subject.Address.Value = "192.0.2.19"
			c.inputs = c.inputs[:1]
			c.grant.Page, c.fleet = selection(t, fleetFixture(t, c.grant.Identity), "needs_classification", c.inputs...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := signedAlert(t)
			change(&c)
			if raw, err := c.read(); raw != nil || err == nil {
				t.Fatal("released mismatched review")
			}
		})
	}
}

func TestReadAlertRefresh(t *testing.T) {
	for name, change := range map[string]func(*AlertGrant){
		"revoked":              func(a *AlertGrant) { a.Page.Access = Revoked },
		"new selection":        func(a *AlertGrant) { a.Page.Selection.Ref = "other" },
		"new viewer":           func(a *AlertGrant) { a.ScopeSHA256 = strings.Repeat("f", 64) },
		"new revision":         func(a *AlertGrant) { a.Revision++ },
		"new checkpoint":       func(a *AlertGrant) { a.CheckpointSHA256 = strings.Repeat("f", 64) },
		"other pair":           func(a *AlertGrant) { a.Evaluation.PolicyRef = "other" },
		"reused grant storage": func(a *AlertGrant) { a.Page.Pins[1].SourceID = "other" },
		"rollback":             func(a *AlertGrant) { a.Page.Now = instant.Add(-time.Nanosecond) },
		"deadline":             func(a *AlertGrant) { a.Page.Now = a.Page.ValidUntil },
		"extension":            func(a *AlertGrant) { a.Page.ValidUntil = a.Page.ValidUntil.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			c := signedAlert(t)
			calls := 0
			current := func() (AlertGrant, error) {
				calls++
				if calls == 2 {
					change(&c.grant)
				}
				return c.grant, nil
			}
			raw, err := ReadAlert(current, c.fleet, c.inputs, c.history)
			if raw != nil || err != ErrUnavailable || calls != 2 {
				t.Fatal("read outlived authority", err)
			}
		})
	}
}

func TestReadAlertReceiptAgesDuringRead(t *testing.T) {
	c := signedAlert(t)
	c.grant.Page.MaxAge = 2 * time.Second
	c.grant.Page.ValidUntil = instant.Add(5 * time.Minute)
	calls := 0
	raw, err := ReadAlert(func() (AlertGrant, error) {
		calls++
		if calls == 2 {
			c.grant.Page.Now = instant.Add(time.Second)
		}
		return c.grant, nil
	}, c.fleet, c.inputs, c.history)
	var frame struct{ At, Until int64 }
	if err != nil || json.Unmarshal(raw, &frame) != nil || frame.At != instant.Unix()+1 ||
		frame.Until != instant.Unix()+90 || !bytes.Contains(raw, []byte("receipt stale")) {
		t.Fatal("receipt age or assessment deadline extended", err)
	}
}
