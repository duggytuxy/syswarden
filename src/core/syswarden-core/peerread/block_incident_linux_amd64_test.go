package peerread

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/incident"
	"syswarden-core/journal"
)

// SignedBlockHistory is shared by the Core and private page regressions.
// Only this synthetic fixture derives trusted pins from its own inputs.
func (b SyntheticBlockReview) SignedBlockHistory(t *testing.T, gaps bool) (incident.ResponseBasis, incident.BlockReplay) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.Mkdir("history", 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := root.Open("history")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	id := b.Records.Decision.Identity
	zero := strings.Repeat("0", 64)
	start := v5.JournalCursor{JournalID: "journal.fixture.1", Identity: id, NextSequence: 1, PreviousSHA256: zero}
	limits := journal.Limits{MaxBytes: 16384, MaxFrames: 2}
	const name = "segment-0123456789abcdef0123456789abcdef.swj"
	log, err := journal.CreateSegment(dir, name, start, limits)
	if err != nil {
		t.Fatal(err)
	}
	data, err := v5.EncodeEvent(b.Records.Event)
	if err != nil {
		t.Fatal(err)
	}
	end := start
	for range 2 {
		receipt, err := log.Append(end, data)
		if err != nil {
			t.Fatal(err)
		}
		end = receipt.End
	}
	frozen, err := log.Freeze(end)
	if err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := v5.JournalCheckpointContext{
		Anchor:    v5.JournalCheckpointAnchor{Cursor: start, NextSequence: 1, PreviousSHA256: zero},
		Authority: v5.JournalCheckpointAuthority{JournalID: start.JournalID, Identity: id, KeyID: "fixture.signer", PublicKey: pub, FirstSequence: 1, LastSequence: 1},
	}
	cp := v5.JournalCheckpoint{Schema: v5.JournalCheckpointSchema, CheckpointID: "fixture.checkpoint", Sequence: "1",
		KeyID: trust.Authority.KeyID, JournalID: start.JournalID, Identity: id, PreviousCheckpointSHA256: zero,
		Start: v5.JournalPosition{NextSequence: "1", PreviousSHA256: zero},
		End:   v5.JournalPosition{NextSequence: "3", PreviousSHA256: end.PreviousSHA256}, SegmentBytes: strconv.Itoa(len(frozen.Data)),
		RecordedAt: "2026-01-01T00:00:02Z", ClockQuality: "synchronized"}
	doc, err := v5.EncodeJournalCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := v5.JournalCheckpointSigningMessage(cp)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := log.PublishCheckpoint(doc, ed25519.Sign(private, msg), trust)
	if closeErr := log.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	event, err := v5.IncidentRecordReferenceFromJSON(v5.ResolvedIncidentRecord{Schema: v5.EventSchema, Identity: id, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	d, err := v5.EncodePolicyDecision(b.Records.Decision)
	if err != nil {
		t.Fatal(err)
	}
	record := v5.ResolvedIncidentRecord{Schema: v5.PolicyDecisionSchema, Identity: id, Data: d}
	decision, err := v5.IncidentRecordReferenceFromJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	selected := incident.EvaluationPin{Event: event, Decision: decision, PolicyRef: b.Selection.PolicyRef, PolicySHA256: b.Selection.PolicySHA256}
	basis := incident.ResponseBasis{Directory: dir, Name: name, Selected: selected, RequiredNativeSources: []string{b.Records.Event.Provenance.SourceID.Value},
		Trust:       v5.JournalExportContext{Source: trust, ExpectedNext: publication.Next, MaxBytes: limits.MaxBytes, MaxFrames: limits.MaxFrames},
		Evaluations: []incident.EvaluationPin{selected}, Records: []v5.ResolvedIncidentRecord{record}}
	if gaps {
		basis.RequiredNativeSources = append(basis.RequiredNativeSources, "sensor.missing")
		missing := selected
		missing.Decision.RecordID = "decision.missing"
		basis.Evaluations = append(basis.Evaluations, missing)
		raw, err := os.ReadFile("../contracts/v5/testdata/incident-contradicted.json")
		if err != nil {
			t.Fatal(err)
		}
		contrary, err := v5.DecodeIncidentRelation(raw)
		if err != nil {
			t.Fatal(err)
		}
		contrary.From, contrary.To = event, decision
		contrary.IncidentID, err = incident.EvaluationIncidentID(id, event)
		if err != nil {
			t.Fatal(err)
		}
		raw, err = v5.EncodeIncidentRelation(contrary)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		basis.Expected = []incident.Pin{{IncidentID: contrary.IncidentID, RelationID: contrary.RelationID, SHA256: hex.EncodeToString(digest[:])},
			{IncidentID: contrary.IncidentID, RelationID: "relation.missing", SHA256: strings.Repeat("b", 64)}}
		basis.Claims = [][]byte{raw}
	}
	x, digest, err := basis.Replay()
	if err != nil {
		t.Fatal(err)
	}
	return basis, incident.BlockReplay{Selected: selected, BasisSHA256: digest, CheckpointSHA256: x.CheckpointSHA256}
}

func TestBlockReplayPreservesTheExactSignedIncident(t *testing.T) {
	b := NewSyntheticBlockReview(t, "current")
	basis, pin := b.SignedBlockHistory(t, true)
	x, _, err := basis.Replay()
	if err != nil || x.Observation.Sequence != "1" {
		t.Fatal("wrong journal position", err)
	}
	want := incident.BlockIncident{IncidentID: x.IncidentID, Evaluations: 2, Unbound: 1, Contradicting: 1, MissingClaims: 1, MissingSources: 1, Degraded: true, ClockUncertain: true}
	for range 2 {
		got, err := basis.ReviewBlock(pin, b.Selection, b.Records, b.At)
		if err != nil || got != want {
			t.Fatal("lost signed evaluation or gap counts", err)
		}
		for _, value := range []any{pin, got} {
			if data, err := json.Marshal(value); err != nil || string(data) != "{}" {
				t.Fatal("private correlation became serializable")
			}
		}
		slices.Reverse(basis.RequiredNativeSources)
		slices.Reverse(basis.Expected)
		slices.Reverse(basis.Evaluations)
	}
	for _, scenario := range []string{"event", "decision", "policy", "basis", "checkpoint", "extra source", "same counts", "other signer", "future claim", "expired", "control"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, p, h, at := b.Selection, b.Records, pin, basis, b.At
			switch scenario {
			case "event":
				p.Selected.Event.RecordID = "different"
			case "decision":
				p.Selected.Decision.RecordID = "different"
			case "policy":
				p.Selected.PolicySHA256 = strings.Repeat("c", 64)
			case "basis":
				p.BasisSHA256 = strings.Repeat("a", 64)
			case "checkpoint":
				p.CheckpointSHA256 = strings.Repeat("a", 64)
			case "extra source":
				h.RequiredNativeSources = append(slices.Clone(h.RequiredNativeSources), "sensor.other")
			case "same counts":
				h.Records = append(slices.Clone(h.Records), h.Records[0])
			case "other signer":
				h.Trust.Source.Authority.PublicKey = slices.Clone(h.Trust.Source.Authority.PublicKey)
				h.Trust.Source.Authority.PublicKey[0] ^= 1
			case "future claim":
				at = at.Add(-5*time.Second - time.Nanosecond)
			case "expired":
				s.MaxAge = 12 * time.Second
			case "control":
				r.Control.ObserverID = "different"
			}
			if got, err := h.ReviewBlock(p, s, r, at); err == nil || got != (incident.BlockIncident{}) {
				t.Fatal("unbound history disclosed")
			}
		})
	}
}

func TestBlockReplayRejectsConflictingControlReferences(t *testing.T) {
	b := NewSyntheticBlockReview(t, "current")
	basis, pin := b.SignedBlockHistory(t, true)
	for _, scenario := range []string{"same", "outcome", "control", "missing endpoint"} {
		t.Run(scenario, func(t *testing.T) {
			h, p := basis, pin
			control, outcome := b.Records.Control, b.Records.Outcome
			if scenario == "control" {
				control.ObserverID = "other"
			}
			if scenario == "outcome" {
				outcome.State = "failed"
			}
			if scenario == "missing endpoint" {
				// Even an unresolved relationship reserves a specific digest.
				claim, err := v5.DecodeIncidentRelation(h.Claims[0])
				if err != nil {
					t.Fatal(err)
				}
				claim.To = v5.IncidentRecordReference{Schema: v5.ControlSnapshotSchema, RecordID: control.SnapshotID, SHA256: strings.Repeat("c", 64)}
				raw, err := v5.EncodeIncidentRelation(claim)
				if err != nil {
					t.Fatal(err)
				}
				digest := sha256.Sum256(raw)
				h.Claims = [][]byte{raw}
				h.Expected = slices.Clone(h.Expected)
				h.Expected[0].SHA256 = hex.EncodeToString(digest[:])
			} else {
				a, err := v5.EncodeActionOutcome(outcome)
				if err != nil {
					t.Fatal(err)
				}
				c, err := v5.EncodeControlSnapshot(control)
				if err != nil {
					t.Fatal(err)
				}
				h.Records = append(slices.Clone(h.Records),
					v5.ResolvedIncidentRecord{Schema: v5.ActionOutcomeSchema, Identity: outcome.Identity, Data: a},
					v5.ResolvedIncidentRecord{Schema: v5.ControlSnapshotSchema, Identity: control.Identity, Data: c})
			}
			_, digest, err := h.ReplayAtIssue(b.At.Unix())
			if err != nil {
				t.Fatal("independent history refused", err)
			}
			p.BasisSHA256 = digest
			got, err := h.ReviewBlock(p, b.Selection, b.Records, b.At)
			if scenario == "same" {
				if err != nil || got.IncidentID == "" {
					t.Fatal("matching references refused", err)
				}
			} else if err == nil || got != (incident.BlockIncident{}) {
				t.Fatal("conflicting history joined to the current control")
			}
		})
	}
}

func TestPeerBlockIncidentRequiresOneLiveReadWindow(t *testing.T) {
	for _, scenario := range []string{"current", "cache", "custody", "unrecorded", "denied", "invalid", "timeout", "replaced", "revoked", "record", "history", "store failure"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := NewSyntheticBlockReview(t, scenario)
				basis, pin := b.SignedBlockHistory(t, true)
				if scenario == "invalid" {
					pin.Selected.Event.SHA256 = strings.Repeat("e", 64)
				}
				if scenario == "custody" {
					b.store.head[0] ^= 1
				}
				var reads atomic.Int32
				checks := 0
				allow := func(at time.Time) bool {
					checks++
					return scenario != "denied" && (scenario != "revoked" || checks == 1) && at.Equal(b.At)
				}
				got, history, err := b.Reader.LookupBlockIncident(t.Context(), b.Row, b.Binding, b.Policy, b.Selection, pin, b.At.Add(time.Second), allow,
					func(ctx context.Context, pins v5.BlockPins, history incident.BlockReplay) (v5.BlockRecords, incident.ResponseBasis, error) {
						reads.Add(1)
						end, ok := ctx.Deadline()
						if !ok || time.Until(end) > time.Second || history != pin || pins != b.Selection.Pins {
							t.Error("wrong selection or timeout")
						}
						records, h := b.Records, basis
						switch scenario {
						case "timeout":
							<-ctx.Done()
						case "record":
							records.Decision.ReasonCode.Value = "different"
						case "history":
							h.Expected = nil
						case "replaced":
							if _, err := b.Reader.Refresh(ctx); err != nil {
								t.Error(err)
							}
						case "store failure":
							return records, h, ErrAuthority
						}
						return records, h, nil
					})
				synctest.Wait()
				noRead := scenario == "cache" || scenario == "custody" || scenario == "unrecorded" || scenario == "denied" || scenario == "invalid"
				if noRead != (reads.Load() == 0) || reads.Load() > 1 {
					t.Fatal("wrong number of private reads")
				}
				if !noRead {
					if _, err := basis.Directory.Stat(); !errors.Is(err, os.ErrClosed) {
						t.Fatal("worker retained a journal descriptor", err)
					}
				}
				if scenario == "current" {
					if err != nil || checks != 2 || got != b.Records || history.IncidentID == "" || history.Contradicting != 1 {
						t.Fatal("missing peer history", err)
					}
				} else if err != ErrAuthority || got != (v5.BlockRecords{}) || history != (incident.BlockIncident{}) {
					t.Fatal("partial peer result escaped")
				}
			})
		})
	}
}
