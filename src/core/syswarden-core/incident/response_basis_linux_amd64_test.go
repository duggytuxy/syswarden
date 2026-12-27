package incident

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

func responseBasisFixture(t *testing.T) ResponseBasis {
	t.Helper()
	in, _, decision := evaluationFixture(t)
	raw := bindingData(t, "native-ip.json")
	s := replayWithPayloads(t, 1, raw)
	dir := reviewDirectory(t)
	limits := journal.Limits{MaxBytes: len(s.Data), MaxFrames: 1}
	log, err := journal.CreateSegment(dir, reviewSegmentName, s.Context.Anchor.Cursor, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := log.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := log.Append(s.Context.Anchor.Cursor, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Freeze(s.Expected.Cursor); err != nil {
		t.Fatal(err)
	}
	if _, err := log.PublishCheckpoint(s.Checkpoint, s.Signature, s.Context); err != nil {
		t.Fatal(err)
	}

	// Two bound evaluations have the same verdict, severity and timestamp.
	// The third expected decision, a relation and a source are missing.
	selected := in.Evaluations[0]
	other, missing := selected, selected
	decision.DecisionID = "decision.other"
	doc, ref := evaluationRecord(t, decision)
	other.Decision, missing.Decision.RecordID = ref, "decision.missing"
	id, err := EvaluationIncidentID(in.Identity, selected.Event)
	if err != nil {
		t.Fatal(err)
	}
	contrary, records := bindingSamples(t, "incident-contradicted.json")
	supporting, _ := bindingSamples(t, "incident-association.json")
	contrary.IncidentID, supporting.IncidentID = id, id
	addReplayClaim(t, &in, contrary)
	addReplayClaim(t, &in, supporting)
	in.Expected = append(in.Expected, Pin{IncidentID: id, RelationID: "relation.missing", SHA256: strings.Repeat("a", 64)})
	return ResponseBasis{
		Directory: dir, Name: reviewSegmentName,
		Trust:    v5.JournalExportContext{Source: s.Context, ExpectedNext: s.Expected, MaxBytes: limits.MaxBytes, MaxFrames: limits.MaxFrames},
		Selected: selected, RequiredNativeSources: []string{"sensor.fixture.1", "missing"},
		Expected: in.Expected, Evaluations: []EvaluationPin{selected, other, missing},
		Claims: in.Claims, Records: append(in.Records, doc, records[2]),
	}
}

func TestResponseBasisReplay(t *testing.T) {
	b := responseBasisFixture(t)
	if data, err := json.Marshal(b); err != nil || string(data) != "{}" {
		t.Fatal("private inputs became serializable", err)
	}
	// Independently encoded synthetic publication, replay inputs and review.
	const want = "b71a50ee0bafd1fe65d4a65575c2b3d594c48febd4246f216f0138c2be670b66"
	review, digest, err := b.Replay()
	if err != nil || digest != want || !review.Bound || !review.Degraded || review.MissingClaims != 1 ||
		review.MissingSources != 1 || review.Unbound != 1 || review.Evaluations != 3 || review.Contradicting != 1 ||
		review.Observation.ReceivedAt != "2026-01-01T00:00:01Z" || review.EvaluatedAt != "2026-01-01T00:00:02Z" {
		t.Fatal("historical digest, evaluation times or coverage changed", err)
	}
	if data, err := json.Marshal(review); err != nil || bytes.Contains(data, []byte(review.EvaluatedAt)) {
		t.Fatal("private evaluation time entered existing alert JSON", err)
	}
	if b.RequiredNativeSources[0] != "sensor.fixture.1" || b.Evaluations[1].Decision.RecordID != "decision.other" ||
		b.Expected[0].RelationID != "relation.fixture.contradicted" {
		t.Fatal("replay reordered caller data")
	}
	slices.Reverse(b.Expected)
	slices.Reverse(b.Evaluations)
	slices.Reverse(b.RequiredNativeSources)
	slices.Reverse(b.Claims)
	slices.Reverse(b.Records)
	if got, again, err := b.Replay(); err != nil || got != review || again != digest {
		t.Fatal("delivery order changed the review or its digest", err)
	}
}

func TestResponseWindowCannotBorrowLaterEvidence(t *testing.T) {
	b := responseBasisFixture(t)
	want, digest, err := b.Replay()
	if err != nil {
		t.Fatal(err)
	}
	// The receipt, selected decision and checkpoint all precede both
	// signed relationship claims. Check every claim at the issue boundary.
	issued := time.Date(2026, 1, 1, 0, 0, 15, 0, time.UTC).Unix()
	for _, earlier := range []int64{0, issued - 1} {
		if got, pin, err := b.ReplayAtIssue(earlier); err != ErrInvalidPlan || pin != "" || got != (AlertExplanation{}) {
			t.Fatal("released a response based on a later relationship", err)
		}
	}
	if got, pin, err := b.ReplayAtIssue(issued); err != nil || got != want || pin != digest {
		t.Fatal("issue boundary changed the original explanation", err)
	}

	// A second, independently bound evaluation can have the same verdict
	// and leave the six displayed lines unchanged.
	other, err := v5.DecodePolicyDecision(b.Records[1].Data)
	if err != nil {
		t.Fatal(err)
	}
	other.EvaluatedAt = "2026-01-01T00:00:15.000000001Z"
	b.Records[1], b.Evaluations[1].Decision = evaluationRecord(t, other)
	for range 2 {
		if got, pin, err := b.Replay(); err != nil || got != want || pin == digest {
			t.Fatal("historical replay lost the later decision", err)
		}
		if got, pin, err := b.ReplayAtIssue(issued); err != ErrInvalidPlan || pin != "" || got != (AlertExplanation{}) {
			t.Fatal("released an explanation using a future decision", err)
		}
		slices.Reverse(b.Records)
		slices.Reverse(b.Evaluations)
	}
}

func TestResponseWindowUsesCollectionTimes(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	stamp := at.Format(time.RFC3339)
	for schema, file := range map[string]string{
		v5.ActionOutcomeSchema: "action-verified.json", v5.ControlSnapshotSchema: "control-cached.json",
		v5.NodeSnapshotSchema: "node-reachable.json", v5.EvidenceDescriptorSchema: "evidence-redacted.json",
	} {
		t.Run(file, func(t *testing.T) {
			records := []v5.ResolvedIncidentRecord{{Schema: schema, Data: bindingData(t, file)}}
			timeline := Timeline{Observations: []Observation{{ReceivedAt: stamp}}}
			if !timeline.availableBy(at.Add(time.Minute), stamp, records) {
				t.Fatal("invalid fixture")
			}
			if timeline.availableBy(at.Add(-time.Second), "2025-12-31T23:59:58Z", records) {
				t.Fatal("accepted a later receipt")
			}
			timeline.Observations = nil
			if timeline.availableBy(at.Add(-time.Second), "2025-12-31T23:59:58Z", records) {
				t.Fatal("accepted a later collection")
			}
		})
	}
}

func TestResponseWindowOrdersReceiptsBeforeEvaluations(t *testing.T) {
	b := responseBasisFixture(t)
	issued := time.Date(2026, 1, 1, 0, 0, 15, 0, time.UTC)
	received := issued.Add(-14 * time.Second)
	other, err := v5.DecodePolicyDecision(b.Records[1].Data)
	if err != nil {
		t.Fatal(err)
	}
	for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		other.EvaluatedAt = received.Add(delta).Format(time.RFC3339Nano)
		b.Records[1], b.Evaluations[1].Decision = evaluationRecord(t, other)
		for range 2 {
			want, digest, err := b.Replay()
			if err != nil || !want.Degraded || !want.Bound || digest == "" {
				t.Fatal("historical replay lost a bound evaluation", err)
			}
			got, pin, err := b.ReplayAtIssue(issued.Unix())
			if delta < 0 {
				if err != ErrInvalidPlan || pin != "" || got != (AlertExplanation{}) {
					t.Fatal("accepted a decision predating its journal receipt")
				}
			} else if err != nil || got != want || pin != digest {
				t.Fatal("ordered receipts changed the explanation", err)
			}
			slices.Reverse(b.Records)
			slices.Reverse(b.Evaluations)
		}
	}
	// An unrelated supplemental decision cannot redefine this event.
	other.DecisionID = "supplemental"
	other.Input.EventSHA256 = strings.Repeat("c", 64)
	record, _ := evaluationRecord(t, other)
	b.Records = append(b.Records, record)
	if _, _, err := b.Replay(); err != nil {
		t.Fatal(err)
	}
	if got, pin, err := b.ReplayAtIssue(issued.Unix()); err != ErrInvalidPlan || pin != "" || got != (AlertExplanation{}) {
		t.Fatal("accepted a different digest for the same event")
	}
	timeline := Timeline{Observations: []Observation{{ReceivedAt: received.Format(time.RFC3339Nano)}}}
	if timeline.availableBy(issued, received.Add(-time.Nanosecond).Format(time.RFC3339Nano), nil) ||
		!timeline.availableBy(issued, received.Format(time.RFC3339Nano), nil) {
		t.Fatal("checkpoint did not bound receipt time")
	}
}

func TestResponseRequiresConsistentMissingEventInputs(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 15, 0, time.UTC).Unix()
	for _, source := range []string{"decision", "evaluation", "relationship"} {
		t.Run(source, func(t *testing.T) {
			for _, conflict := range []bool{false, true} {
				b := responseBasisFixture(t)
				v, err := v5.DecodePolicyDecision(b.Records[0].Data)
				if err != nil {
					t.Fatal(err)
				}
				v.DecisionID = "supplemental.one"
				v.Input = v5.DecisionInput{EventID: "missing.event", EventSHA256: strings.Repeat("a", 64)}
				rec, _ := evaluationRecord(t, v)
				b.Records = append(b.Records, rec)
				ref := v5.IncidentRecordReference{Schema: v5.EventSchema, RecordID: v.Input.EventID, SHA256: v.Input.EventSHA256}
				if conflict {
					ref.SHA256 = strings.Repeat("b", 64)
				}
				switch source {
				case "decision":
					v.DecisionID = "supplemental.two"
					v.Input.EventSHA256 = ref.SHA256
					rec, _ = evaluationRecord(t, v)
					b.Records = append(b.Records, rec)
				case "evaluation":
					b.Evaluations[2].Event = ref
				case "relationship":
					relation, err := v5.DecodeIncidentRelation(b.Claims[0])
					if err != nil {
						t.Fatal(err)
					}
					relation.From = ref
					var plan Input
					addReplayClaim(t, &plan, relation)
					b.Claims[0], b.Expected[0] = plan.Claims[0], plan.Expected[0]
				}
				want, digest, err := b.Replay()
				if err != nil || !want.Degraded || !want.Bound || digest == "" {
					t.Fatal("historical replay lost a bound decision or hid a gap", err)
				}
				for range 2 {
					got, pin, err := b.ReplayAtIssue(issued)
					if conflict {
						if err != ErrInvalidPlan || pin != "" || got != (AlertExplanation{}) {
							t.Fatal("absent event concealed conflicting digests", err)
						}
					} else if err != nil || got != want || pin != digest {
						t.Fatal("matching references changed historical replay", err)
					}
					slices.Reverse(b.Records)
					slices.Reverse(b.Evaluations)
					slices.Reverse(b.Claims)
				}
			}
		})
	}
}

func TestResponseBasisBindsInputsEvenWhenReviewMatches(t *testing.T) {
	source := responseBasisFixture(t)
	review, digest, err := source.Replay()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ResponseBasis){
		"selection":          func(b *ResponseBasis) { b.Selected = b.Evaluations[1] },
		"missing source":     func(b *ResponseBasis) { b.RequiredNativeSources[1] = "different" },
		"missing relation":   func(b *ResponseBasis) { b.Expected[2].SHA256 = strings.Repeat("b", 64) },
		"missing evaluation": func(b *ResponseBasis) { b.Evaluations[2].Decision.RecordID = "another" },
		"raw claim":          func(b *ResponseBasis) { b.Claims[0] = append(bytes.Clone(b.Claims[0]), '\n') },
		"raw record":         func(b *ResponseBasis) { b.Records[0].Data = append(bytes.Clone(b.Records[0].Data), '\n') },
		"additional claim":   func(b *ResponseBasis) { b.Claims = append(b.Claims, b.Claims[0]) },
		"additional record":  func(b *ResponseBasis) { b.Records = append(b.Records, b.Records[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			b := source
			b.RequiredNativeSources = slices.Clone(b.RequiredNativeSources)
			b.Expected, b.Evaluations = slices.Clone(b.Expected), slices.Clone(b.Evaluations)
			b.Claims, b.Records = slices.Clone(b.Claims), slices.Clone(b.Records)
			change(&b)
			if got, actual, err := b.Replay(); err != nil || got != review || !validDigest(actual) || actual == digest {
				t.Fatal("changed input lost its independent commitment", err)
			}
		})
	}
}

func requireResponseBasisFailure(t *testing.T, b ResponseBasis) {
	t.Helper()
	if review, digest, err := b.Replay(); err == nil || review != (AlertExplanation{}) || digest != "" {
		t.Fatal("invalid replay returned a historical result")
	}
}

func TestResponseBasisRejectsSubstitutionAndMissingSelection(t *testing.T) {
	source := responseBasisFixture(t)
	for name, change := range map[string]func(*ResponseBasis){
		"unselected policy":         func(b *ResponseBasis) { b.Selected.PolicyRef = "other" },
		"missing selected decision": func(b *ResponseBasis) { b.Records = b.Records[1:] },
		"unbound selected decision": func(b *ResponseBasis) { b.Selected = b.Evaluations[2] },
		"decision conflict": func(b *ResponseBasis) {
			b.Evaluations[0].Decision.SHA256 = strings.Repeat("c", 64)
			b.Selected = b.Evaluations[0]
		},
		"different epoch":  func(b *ResponseBasis) { b.Records[0].Identity.Epoch = "other" },
		"different schema": func(b *ResponseBasis) { b.Records[0].Schema = v5.EventSchema },
		"unplanned claim":  func(b *ResponseBasis) { b.Expected = b.Expected[1:] },
		"signer":           func(b *ResponseBasis) { b.Trust.Source.Authority.PublicKey = nil },
		"anchor":           func(b *ResponseBasis) { b.Trust.ExpectedNext.Cursor.NextSequence++ },
		"truncated budget": func(b *ResponseBasis) { b.Trust.MaxBytes-- },
	} {
		t.Run(name, func(t *testing.T) {
			b := source
			b.Evaluations, b.Records = slices.Clone(b.Evaluations), slices.Clone(b.Records)
			change(&b)
			requireResponseBasisFailure(t, b)
		})
	}
	oversized := ResponseBasis{Claims: make([][]byte, MaxRelations+1)}
	if got, digest, err := oversized.Replay(); err != ErrReplayLimit || got != (AlertExplanation{}) || digest != "" {
		t.Fatal("replay did not enforce limits before journal access", err)
	}
}

func TestResponseBasisReopensPrivateJournal(t *testing.T) {
	b := responseBasisFixture(t)
	unchanged := b.WatchPublication()
	if unchanged == nil || b.WithCustody(journal.CustodiedWindow{}).WatchPublication() != nil {
		t.Fatal("missing custody was treated as historical access")
	}
	limits := journal.Limits{MaxBytes: b.Trust.MaxBytes, MaxFrames: b.Trust.MaxFrames}
	locked, err := journal.OpenPublishedSegment(b.Directory, b.Name, b.Trust.Source, limits)
	if err != nil {
		t.Fatal(err)
	}
	requireResponseBasisFailure(t, b)
	if err := locked.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Replay(); err != nil || !unchanged() {
		t.Fatal("replay failed after lock release", err)
	}
	root, err := os.OpenRoot(b.Directory.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(reviewSegmentName)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err := root.WriteFile(reviewSegmentName, data, 0600); err != nil {
		t.Fatal(err)
	}
	// Force a distinct modification time even on a coarse filesystem.
	stamp := time.Unix(1, 0)
	if err := root.Chtimes(reviewSegmentName, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if unchanged() {
		t.Fatal("missed a modified historical journal")
	}
	requireResponseBasisFailure(t, b)
	if after, err := root.ReadFile(reviewSegmentName); err != nil || !bytes.Equal(data, after) {
		t.Fatal("failed replay altered stored evidence", err)
	}
}

func TestResponseEvidenceRequiresConsistentParentChronology(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 15, 0, time.UTC)
	for _, name := range []string{"earlier", "equal", "later", "different parent", "absent parent",
		"matching children", "conflicting children", "matching link", "conflicting link"} {
		t.Run(name, func(t *testing.T) {
			b := responseBasisFixture(t)
			parent, err := v5.DecodeEvidenceDescriptor(bindingData(t, "evidence-redacted.json"))
			if err != nil {
				t.Fatal(err)
			}
			child, err := v5.DecodeEvidenceDescriptor(bindingData(t, "evidence-derived.json"))
			if err != nil {
				t.Fatal(err)
			}
			at, err := time.Parse(time.RFC3339Nano, parent.CollectedAt)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "earlier", "absent parent":
				child.CollectedAt = at.Add(-time.Nanosecond).Format(time.RFC3339Nano)
			case "later":
				child.CollectedAt = at.Add(time.Nanosecond).Format(time.RFC3339Nano)
			case "different parent":
				child.Parent.SHA256.Value = strings.Repeat("a", 64)
			}
			relation, err := v5.DecodeIncidentRelation(b.Claims[0])
			if err != nil {
				t.Fatal(err)
			}
			relation.Evidence.Ref.Value = child.EvidenceID
			relation.Evidence.SHA256.Value, err = v5.EvidenceDescriptorSHA256(child)
			if err != nil {
				t.Fatal(err)
			}
			var plan Input
			addReplayClaim(t, &plan, relation)
			b.Expected[0], b.Claims[0] = plan.Expected[0], plan.Claims[0]
			descriptors := []v5.EvidenceDescriptor{child}
			switch name {
			case "absent parent":
				// No other declaration of this parent.
			case "matching children", "conflicting children":
				sibling := child
				sibling.EvidenceID = "evidence.sibling"
				if name == "conflicting children" {
					sibling.Parent.SHA256.Value = strings.Repeat("b", 64)
				}
				descriptors = append(descriptors, sibling)
			case "matching link", "conflicting link":
				other, err := v5.DecodeIncidentRelation(b.Claims[1])
				if err != nil {
					t.Fatal(err)
				}
				other.Evidence = child.Parent
				if name == "conflicting link" {
					other.Evidence.SHA256.Value = strings.Repeat("b", 64)
				}
				addReplayClaim(t, &plan, other)
				b.Expected[1], b.Claims[1] = plan.Expected[1], plan.Claims[1]
			default:
				descriptors = append(descriptors, parent)
			}
			for _, descriptor := range descriptors {
				data, err := v5.EncodeEvidenceDescriptor(descriptor)
				if err != nil {
					t.Fatal(err)
				}
				b.Records = append(b.Records, v5.ResolvedIncidentRecord{Schema: descriptor.Schema, Identity: descriptor.Identity, Data: data})
			}
			want, digest, err := b.Replay()
			if err != nil || !want.Degraded || want.Contradicting != 1 || digest == "" {
				t.Fatal("historical replay lost a conflicting assessment", err)
			}
			for range 2 {
				got, pin, err := b.ReplayAtIssue(issued.Unix())
				if name == "earlier" || name == "different parent" || strings.HasPrefix(name, "conflicting ") {
					if err != ErrInvalidPlan || pin != "" || got != (AlertExplanation{}) {
						t.Fatal("inconsistent evidence lineage released a response link", err)
					}
				} else if err != nil || got != want || pin != digest {
					t.Fatal("response changed a consistent or unresolved history", err)
				}
				slices.Reverse(b.Records)
				slices.Reverse(b.Claims)
			}
		})
	}
}

func TestResponseRelationshipsRequireAvailableInputs(t *testing.T) {
	b := responseBasisFixture(t)
	issued := time.Date(2026, 1, 1, 0, 0, 15, 0, time.UTC)
	relation, err := v5.DecodeIncidentRelation(b.Claims[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		relation.RecordedAt = issued.Add(-13*time.Second + delta).Format(time.RFC3339Nano)
		for range 2 {
			var input Input
			addReplayClaim(t, &input, relation)
			b.Expected[0], b.Claims[0] = input.Expected[0], input.Claims[0]
			for range 2 {
				want, digest, err := b.Replay()
				if err != nil || !want.Degraded || want.Contradicting != 1 || digest == "" {
					t.Fatal("historical replay lost a conflicting assessment", err)
				}
				got, pin, err := b.ReplayAtIssue(issued.Unix())
				if delta < 0 {
					if err != ErrInvalidPlan || pin != "" || got != (AlertExplanation{}) {
						t.Fatal("response used a relationship predating its decision", err)
					}
				} else if err != nil || got != want || pin != digest {
					t.Fatal("a later unrelated input blocked a valid relationship", err)
				}
				slices.Reverse(b.Expected)
				slices.Reverse(b.Claims)
				slices.Reverse(b.Records)
			}
			relation.From, relation.To = relation.To, relation.From
		}
	}
	// The supporting descriptor is a separate input, even if an endpoint
	// is absent. An absent descriptor supplies no collection time.
	descriptor, err := v5.DecodeEvidenceDescriptor(b.Records[2].Data)
	if err != nil {
		t.Fatal(err)
	}
	descriptor.CollectedAt = issued.Format(time.RFC3339Nano)
	b.Records[2].Data, err = v5.EncodeEvidenceDescriptor(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	relation.Evidence.SHA256.Value, err = v5.EvidenceDescriptorSHA256(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	relation.To.RecordID = "missing.endpoint"
	var in Input
	addReplayClaim(t, &in, relation)
	b.Expected, b.Claims = in.Expected, in.Claims
	if _, _, err := b.Replay(); err != nil {
		t.Fatal(err)
	}
	if got, pin, err := b.ReplayAtIssue(issued.Unix()); err != ErrInvalidPlan || pin != "" || got != (AlertExplanation{}) {
		t.Fatal("response used a relationship predating its evidence", err)
	}
	b.Records = b.Records[:2]
	if got, pin, err := b.ReplayAtIssue(issued.Unix()); err != nil || !got.Degraded || pin == "" {
		t.Fatal("absent evidence acquired a fictitious collection time", err)
	}
}
