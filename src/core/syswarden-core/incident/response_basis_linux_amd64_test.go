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
