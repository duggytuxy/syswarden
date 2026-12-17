package incident

import (
	"slices"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func TestReviewAlertSelectsExactEvaluation(t *testing.T) {
	in, event, d := evaluationFixture(t)
	pin := in.Evaluations[0]
	id, err := EvaluationIncidentID(in.Identity, pin.Event)
	if err != nil {
		t.Fatal(err)
	}
	other := event
	other.EventID.Value = "event.other"
	in.Segment = replayWithEvents(t, other, event, event)
	in.RequiredNativeSources = append(in.RequiredNativeSources, "source.missing")

	// A second decision about this event disagrees with the selected one.
	alternative, d2 := pin, d
	d2.DecisionID, d2.Verdict.Value, d2.Severity.Value = "decision.alternative", "allow", "low"
	d2.EvaluatedAt = "2026-01-01T00:01:00Z"
	doc, ref := evaluationRecord(t, d2)
	alternative.Decision = ref
	in.Records = append(in.Records, doc, doc)
	missing := pin
	missing.Decision.RecordID = "decision.missing"
	unrelated := missing
	unrelated.Decision.RecordID = "decision.unrelated"
	unrelated.Event.RecordID = other.EventID.Value
	unrelated.Event.SHA256, err = v5.DecisionEventSHA256(other)
	if err != nil {
		t.Fatal(err)
	}
	in.Evaluations = append(in.Evaluations, alternative, unrelated, missing)
	claim, docs := bindingSamples(t, "incident-contradicted.json")
	in.Records = append(in.Records, docs[2])
	claim.IncidentID = id
	addReplayClaim(t, &in, claim)
	claim.RelationID = "second.contradiction"
	addReplayClaim(t, &in, claim)
	claim.IncidentID, claim.RelationID = "other.incident", "other.contradiction"
	addReplayClaim(t, &in, claim)
	in.Expected = append(in.Expected,
		Pin{IncidentID: id, RelationID: "missing.claim", SHA256: strings.Repeat("a", 64)},
		Pin{IncidentID: claim.IncidentID, RelationID: "other.missing", SHA256: strings.Repeat("b", 64)})

	want := AlertExplanation{
		Observation: Observation{Format: event.Provenance.Format, Ref: pin.Event, Sequence: "2",
			SourceID: event.Provenance.SourceID, ClockQuality: event.ClockQuality, ReceivedAt: event.ReceivedAt,
			ObservedAt: event.ObservedAt, Code: event.ObservationCode},
		IncidentID: id, CheckpointSHA256: in.Segment.Expected.PreviousSHA256, EvaluatedAt: d.EvaluatedAt,
		Verdict: d.Verdict, DecisionSeverity: d.Severity, Bound: true, Degraded: true,
		Evaluations: 3, Unbound: 1, MissingSources: 1, MissingClaims: 1, Contradicting: 2,
	}
	for range 2 {
		if got, err := ReviewAlert(in, pin); err != nil || got != want {
			t.Fatal("wrong selected decision, event position or incident counts", err)
		}
		second := want
		second.EvaluatedAt, second.Verdict, second.DecisionSeverity = d2.EvaluatedAt, d2.Verdict, d2.Severity
		if got, err := ReviewAlert(in, alternative); err != nil || got != second {
			t.Fatal("another evaluation changed the selected classification", err)
		}
		slices.Reverse(in.Evaluations)
		slices.Reverse(in.Records)
		slices.Reverse(in.Claims)
		slices.Reverse(in.Expected)
	}
}

func TestReviewAlertUnboundClassification(t *testing.T) {
	for _, state := range []string{v5.Missing, v5.Unavailable} {
		t.Run(state, func(t *testing.T) {
			in, _, d := evaluationFixture(t)
			// Keep the original bound decision as a competing evaluation.
			pin := in.Evaluations[0]
			pin.Decision.RecordID = "decision.unbound"
			if state == v5.Unavailable {
				d.DecisionID = pin.Decision.RecordID
				d.PolicyRef, d.PolicySHA256 = v5.Field{State: v5.Missing}, v5.Field{State: v5.Missing}
				d.Verdict, d.Severity = v5.Field{State: v5.Missing}, v5.Field{State: v5.Rejected}
				doc, ref := evaluationRecord(t, d)
				pin.Decision = ref
				in.Records = append(in.Records, doc)
			}
			in.Evaluations = append(in.Evaluations, pin)
			got, err := ReviewAlert(in, pin)
			want := v5.Field{State: state}
			if err != nil || got.Bound || got.EvaluatedAt != "" || !got.Degraded || got.Verdict != want || got.DecisionSeverity != want ||
				got.Evaluations != 2 || got.Unbound != 1 {
				t.Fatal("unbound selection inherited a classification or lost its availability", err)
			}
		})
	}
}

func TestReviewAlertPreservesBoundQualityAndWindowGaps(t *testing.T) {
	for _, state := range []string{v5.Present, v5.Stale, v5.Partial, v5.Missing} {
		t.Run(state, func(t *testing.T) {
			in, event, d := evaluationFixture(t)
			event.ClockQuality, d.ClockQuality = "synchronized", "synchronized"
			hash, err := v5.DecisionEventSHA256(event)
			if err != nil {
				t.Fatal(err)
			}
			in.Segment = replayWithEvents(t, event)
			d.Input.EventSHA256, in.Evaluations[0].Event.SHA256 = hash, hash
			d.Verdict.State, d.Severity.State = state, state
			if state == v5.Missing {
				d.Verdict.Value, d.Severity.Value = "", ""
			}
			in.Records[0], in.Evaluations[0].Decision = evaluationRecord(t, d)
			got, err := ReviewAlert(in, in.Evaluations[0])
			if err != nil || !got.Bound || got.Degraded != (state != v5.Present) ||
				got.Verdict != d.Verdict || got.DecisionSeverity != d.Severity {
				t.Fatal("bound decision changed availability", err)
			}
			in.Expected = []Pin{{IncidentID: "another", RelationID: "lost", SHA256: strings.Repeat("a", 64)}}
			got, err = ReviewAlert(in, in.Evaluations[0])
			if err != nil || !got.Degraded || got.MissingClaims != 0 || got.Unbound != 0 {
				t.Fatal("window gap hidden or assigned to another incident", err)
			}
		})
	}
}

func TestReviewAlertRejectsUnselectedOrInvalidInputs(t *testing.T) {
	for _, kind := range []string{"policy", "digest", "event", "decision", "empty-window", "conflict", "signature", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			in, _, d := evaluationFixture(t)
			pin := in.Evaluations[0]
			switch kind {
			case "policy":
				pin.PolicyRef = "unselected"
			case "digest":
				pin.PolicySHA256 = strings.Repeat("b", 64)
			case "event":
				pin.Event.SHA256 = strings.Repeat("b", 64)
			case "decision":
				pin.Decision.SHA256 = strings.Repeat("b", 64)
			case "empty-window":
				in.Segment = replayWithEvents(t)
			case "conflict":
				d.Verdict.Value = "allow"
				doc, _ := evaluationRecord(t, d)
				in.Records = append(in.Records, doc)
			case "signature":
				in.Segment.Signature[0] ^= 1
			case "duplicate":
				in.Evaluations = append(in.Evaluations, pin)
			}
			if got, err := ReviewAlert(in, pin); err == nil || got != (AlertExplanation{}) {
				t.Fatal("invalid review exposed a result")
			}
		})
	}
}
