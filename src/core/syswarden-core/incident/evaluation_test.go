package incident

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func evaluationFixture(t *testing.T) (Input, v5.Event, v5.PolicyDecision) {
	t.Helper()
	in := replayFixture(t)
	relation, err := v5.DecodeIncidentRelation(in.Claims[0])
	if err != nil {
		t.Fatal(err)
	}
	event, _ := replayFixtureEvents(t)
	decision, err := v5.DecodePolicyDecision(in.Records[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	// bindingData strips the fixture's final LF. Policy binding covers it.
	policy := append(bindingData(t, "decision-policy-input.txt"), '\n')
	sum := sha256.Sum256(policy)
	pin := EvaluationPin{Event: relation.From, Decision: relation.To, PolicyRef: "policy.fixture.1", PolicySHA256: hex.EncodeToString(sum[:])}
	if err = v5.CheckPolicyDecisionBinding(decision, v5.DecisionReadContext{
		EventIdentity: in.Identity, Event: event, PolicyRef: pin.PolicyRef, PolicySHA256: pin.PolicySHA256,
	}); err != nil {
		t.Fatal(err)
	}
	in.Expected, in.Claims = nil, nil
	in.Records = in.Records[:1:1]
	in.Evaluations = []EvaluationPin{pin}
	return in, event, decision
}

func evaluationRecord(t *testing.T, d v5.PolicyDecision) (v5.ResolvedIncidentRecord, v5.IncidentRecordReference) {
	t.Helper()
	data, err := v5.EncodePolicyDecision(d)
	if err != nil {
		t.Fatal(err)
	}
	record := v5.ResolvedIncidentRecord{Schema: v5.PolicyDecisionSchema, Identity: d.Identity, Data: data}
	ref, err := v5.IncidentRecordReferenceFromJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	return record, ref
}

func TestEvaluationIncidentIdentity(t *testing.T) {
	in, _, _ := evaluationFixture(t)
	ref := in.Evaluations[0].Event
	const golden = "evaluation.89d3fa2309fc15f6af77cfa2189799a7e4978119e78ad46b6316a0c3dc11c827"
	id, err := EvaluationIncidentID(in.Identity, ref)
	if err != nil || id != golden {
		t.Fatal("evaluation ID changed", err)
	}
	for _, kind := range []string{"cluster", "node", "epoch", "event", "digest"} {
		scope, other := in.Identity, ref
		switch kind {
		case "cluster":
			scope.ClusterID = "cluster.other"
		case "node":
			scope.NodeID = "node.other"
		case "epoch":
			scope.Epoch = "generation.other"
		case "event":
			other.RecordID = "other.event"
		case "digest":
			other.SHA256 = strings.Repeat("a", 64)
		}
		if value, err := EvaluationIncidentID(scope, other); err != nil || value == "" || value == id {
			t.Fatal("identity collision", kind, err)
		}
	}
	if value, err := EvaluationIncidentID(in.Identity, in.Evaluations[0].Decision); !errors.Is(err, ErrInvalidPlan) || value != "" {
		t.Fatal("decision substituted for event")
	}
}

func TestEvaluationReplayIndependentOfDeliveryOrder(t *testing.T) {
	in, first, d := evaluationFixture(t)
	// Identical source, address and times cannot group separate event IDs.
	second := first
	second.EventID.Value = "event.fixture.2"
	in.Segment = replayWithEvents(t, first, second, first)
	base := in.Evaluations[0]
	add := func(p EvaluationPin, decision v5.PolicyDecision) EvaluationPin {
		record, ref := evaluationRecord(t, decision)
		p.Decision = ref
		in.Records = append(in.Records, record)
		in.Evaluations = append(in.Evaluations, p)
		return p
	}
	d.DecisionID = "decision.fixture.2"
	d.Verdict.Value = "allow"
	later := add(base, d)
	d.DecisionID = "decision.fixture.10"
	d.EvaluatedAt = "2025-01-01T00:00:00Z"
	earlier := add(base, d)
	secondPin := base
	secondPin.Event.RecordID = second.EventID.Value
	hash, err := v5.DecisionEventSHA256(second)
	if err != nil {
		t.Fatal(err)
	}
	secondPin.Event.SHA256 = hash
	d.Input = v5.DecisionInput{EventID: second.EventID.Value, EventSHA256: hash}
	d.DecisionID = "decision.other"
	secondPin = add(secondPin, d)
	want := make(map[string][]EvaluationPin)
	for _, pins := range [][]EvaluationPin{{base, earlier, later}, {secondPin}} {
		id, err := EvaluationIncidentID(in.Identity, pins[0].Event)
		if err != nil {
			t.Fatal(err)
		}
		want[id] = pins
	}
	got := replayCheck(t, in)
	if len(got.Incidents) != 2 || got.Incidents[0].ID >= got.Incidents[1].ID || len(got.Observations) != 2 {
		t.Fatal("unstable grouping or duplicate event")
	}
	for _, g := range got.Incidents {
		pins, ok := want[g.ID]
		if !ok || len(g.Evaluations) != len(pins) || len(g.Links) != 0 || len(g.Missing) != 0 {
			t.Fatal("incorrect evaluation membership")
		}
		for i, e := range g.Evaluations {
			if !e.Bound || e.Pin != pins[i] || e.EventQuality.Origin.Value != "sensor.fixture.1" || e.DecisionQuality.Origin.Value != "core.fixture.1" {
				t.Fatal("lost input binding, quality or lexical decision order")
			}
		}
	}
	in.Records = append(in.Records, in.Records[0])
	slices.Reverse(in.Records)
	slices.Reverse(in.Evaluations)
	if !reflect.DeepEqual(got, replayCheck(t, in)) {
		t.Fatal("delivery order changed evaluation replay")
	}
}

func TestEvaluationReplayMissingInputs(t *testing.T) {
	for _, kind := range []string{"event", "decision", "both"} {
		t.Run(kind, func(t *testing.T) {
			in, _, _ := evaluationFixture(t)
			if kind != "decision" {
				in.Segment = replayWithEvents(t)
			}
			if kind != "event" {
				in.Records = nil
			}
			got := replayCheck(t, in)
			if !got.Degraded || len(got.Incidents) != 1 || !got.Incidents[0].Degraded || len(got.Incidents[0].Evaluations) != 1 {
				t.Fatal("missing input concealed")
			}
			e := got.Incidents[0].Evaluations[0]
			if e.Bound || e.Pin != in.Evaluations[0] || (e.EventQuality.Availability == v5.Missing) != (kind != "decision") ||
				(e.DecisionQuality.Availability == v5.Missing) != (kind != "event") {
				t.Fatal("missing endpoint misrepresented")
			}
		})
	}
}

func TestEvaluationBindingPreservesVerdictQuality(t *testing.T) {
	for _, state := range []string{v5.Present, v5.Stale, v5.Unavailable} {
		in, event, d := evaluationFixture(t)
		event.ClockQuality = "synchronized"
		d.ClockQuality = "synchronized"
		d.Verdict.State = state
		if state == v5.Unavailable {
			d.Verdict.Value = ""
		}
		hash, err := v5.DecisionEventSHA256(event)
		if err != nil {
			t.Fatal(err)
		}
		d.Input.EventSHA256 = hash
		in.Segment = replayWithEvents(t, event)
		in.Evaluations[0].Event.SHA256 = hash
		in.Records[0], in.Evaluations[0].Decision = evaluationRecord(t, d)
		got := replayCheck(t, in)
		e := got.Incidents[0].Evaluations[0]
		degraded := state != v5.Present
		if !e.Bound || e.EventQuality.Degraded || e.DecisionQuality.Availability != state || e.DecisionQuality.Degraded != degraded ||
			got.Incidents[0].Degraded != degraded || got.Degraded != degraded {
			t.Fatal("input equality changed historical verdict quality", state)
		}
	}
}

func TestEvaluationReplayRejectsSubstitution(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"duplicate", ErrInvalidPlan}, {"wrong-schema", ErrInvalidPlan}, {"event-hash", ErrRecordConflict}, {"decision-hash", ErrRecordConflict},
		{"policy-ref", ErrRecordConflict}, {"policy-no-lf", ErrRecordConflict}, {"changed-event", ErrRecordConflict},
		{"decision-input", ErrRecordConflict}, {"decision-policy", ErrRecordConflict}, {"other-epoch", ErrInvalidRecord},
		{"missing-event", ErrRecordConflict}, {"missing-decision", ErrRecordConflict}, {"conflicting-pins", ErrRecordConflict},
		{"relation-conflict", ErrRecordConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, event, d := evaluationFixture(t)
			p := &in.Evaluations[0]
			other := strings.Repeat("a", 64)
			switch tc.name {
			case "duplicate":
				in.Evaluations = append(in.Evaluations, *p)
			case "wrong-schema":
				p.Event.Schema = v5.PolicyDecisionSchema
			case "event-hash":
				p.Event.SHA256 = other
			case "decision-hash":
				p.Decision.SHA256 = other
			case "policy-ref":
				p.PolicyRef = "policy.other"
			case "policy-no-lf":
				digest := sha256.Sum256(bindingData(t, "decision-policy-input.txt"))
				p.PolicySHA256 = hex.EncodeToString(digest[:])
			case "changed-event":
				// Both pinned records match their bytes. The event is no
				// longer the exact input the original decision evaluated.
				event.Layer.Value = "L7"
				in.Segment = replayWithEvents(t, event)
				hash, err := v5.DecisionEventSHA256(event)
				if err != nil {
					t.Fatal(err)
				}
				p.Event.SHA256 = hash
			case "decision-input", "decision-policy", "other-epoch":
				switch tc.name {
				case "decision-input":
					d.Input.EventID = "other.event"
				case "decision-policy":
					d.PolicySHA256.Value = other
				case "other-epoch":
					d.Identity.Epoch = "generation.other"
				}
				in.Records[0], p.Decision = evaluationRecord(t, d)
			case "missing-event":
				in.Segment = replayWithEvents(t)
				p.PolicyRef = "policy.other"
			case "missing-decision":
				in.Records = nil
				p.Event.SHA256 = other
			case "conflicting-pins":
				in.Records = nil
				in.Segment = replayWithEvents(t)
				conflict := *p
				conflict.Decision.RecordID = "decision.other"
				conflict.Event.SHA256 = other
				in.Evaluations = append(in.Evaluations, conflict)
			case "relation-conflict":
				in = replayFixture(t)
				p.Event.SHA256 = other
				in.Evaluations = []EvaluationPin{*p}
			}
			if got, err := Replay(in); !errors.Is(err, tc.want) || !reflect.DeepEqual(got, Timeline{}) {
				t.Fatal("substitution exposed a result", err)
			}
		})
	}
}

func TestEvaluationReplaySharedLimits(t *testing.T) {
	only, _, _ := evaluationFixture(t)
	in := replayFixture(t)
	p := only.Evaluations[0]
	for i := len(in.Expected); i < MaxFanOut; i++ {
		p.Decision.RecordID = "missing." + strconv.Itoa(i)
		in.Evaluations = append(in.Evaluations, p)
	}
	replayCheck(t, in)
	p.Decision.RecordID = "missing.extra"
	in.Evaluations = append(in.Evaluations, p)
	if got, err := Replay(in); !errors.Is(err, ErrReplayLimit) || !reflect.DeepEqual(got, Timeline{}) {
		t.Fatal("split fan-out bypassed the bound", err)
	}
	in.Evaluations = make([]EvaluationPin, MaxRelations-len(in.Expected)+1)
	if got, err := Replay(in); !errors.Is(err, ErrReplayLimit) || !reflect.DeepEqual(got, Timeline{}) {
		t.Fatal("evaluation inventory bypassed the bound", err)
	}
}

func TestEvaluationReplayRequiresPresentPolicy(t *testing.T) {
	for _, state := range []string{v5.Unavailable, v5.Stale, v5.Partial} {
		t.Run(state, func(t *testing.T) {
			in, _, _ := evaluationFixture(t)
			d, err := v5.DecodePolicyDecision(bindingData(t, "decision-unavailable.json"))
			if err != nil {
				t.Fatal(err)
			}
			pin := &in.Evaluations[0]
			if state != v5.Unavailable {
				d.PolicyRef = v5.Field{State: state, Value: pin.PolicyRef}
				d.PolicySHA256 = v5.Field{State: state, Value: pin.PolicySHA256}
			}
			in.Records[0], pin.Decision = evaluationRecord(t, d)
			got := replayCheck(t, in)
			if len(got.Incidents) != 1 || len(got.Incidents[0].Evaluations) != 1 || !got.Degraded || !got.Incidents[0].Degraded {
				t.Fatal("incomplete policy lost its incident or coverage gap")
			}
			e := got.Incidents[0].Evaluations[0]
			if e.Bound || e.Pin != *pin || e.DecisionQuality.Availability != v5.Unavailable {
				t.Fatal("incomplete policy promoted an evaluation")
			}
			if state != v5.Unavailable {
				d.PolicySHA256.Value = strings.Repeat("b", 64)
				in.Records[0], pin.Decision = evaluationRecord(t, d)
				if view, err := Replay(in); !errors.Is(err, ErrRecordConflict) || !reflect.DeepEqual(view, Timeline{}) {
					t.Fatal("an incomplete policy hid conflicting bytes", err)
				}
			}
		})
	}
}

func TestEvaluationPolicyIdentityAcrossWindow(t *testing.T) {
	for _, kind := range []string{"complete", "missing", "pins-only", "supplement", "relations-only"} {
		t.Run(kind, func(t *testing.T) {
			in, _, d := evaluationFixture(t)
			second := in.Evaluations[0]
			d.DecisionID = "decision.second"
			d.PolicySHA256.Value = strings.Repeat("b", 64)
			record, ref := evaluationRecord(t, d)
			second.Decision = ref
			second.PolicySHA256 = d.PolicySHA256.Value
			in.Evaluations = append(in.Evaluations, second)
			in.Records = append(in.Records, record)
			switch kind {
			case "missing":
				in.Records = in.Records[:1]
			case "pins-only":
				in.Records = nil
			case "supplement":
				in.Evaluations = in.Evaluations[:1]
			case "relations-only":
				in = replayFixture(t)
				in.Records = append(in.Records, record)
			}
			for range 2 {
				if got, err := Replay(in); !errors.Is(err, ErrRecordConflict) || !reflect.DeepEqual(got, Timeline{}) {
					t.Fatal("one immutable policy reference resolved to different digests", err)
				}
				slices.Reverse(in.Evaluations)
				slices.Reverse(in.Records)
			}
		})
	}
}

func TestEvaluationKeepsPinnedContradiction(t *testing.T) {
	in, _, _ := evaluationFixture(t)
	id, err := EvaluationIncidentID(in.Identity, in.Evaluations[0].Event)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"incident-association.json", "incident-contradicted.json"} {
		r, records := bindingSamples(t, name)
		r.IncidentID = id
		addReplayClaim(t, &in, r)
		if len(in.Records) == 1 {
			in.Records = append(in.Records, records[2])
		}
	}
	got := replayCheck(t, in)
	if len(got.Incidents) != 1 {
		t.Fatal("split authorized incident")
	}
	group := got.Incidents[0]
	if !group.Contradicted || !group.Degraded || !got.Degraded || len(group.Links) != 2 ||
		len(group.Evaluations) != 1 || !group.Evaluations[0].Bound {
		t.Fatal("binding a decision concealed contrary evidence")
	}
	slices.Reverse(in.Expected)
	slices.Reverse(in.Claims)
	slices.Reverse(in.Records)
	if !reflect.DeepEqual(got, replayCheck(t, in)) {
		t.Fatal("delivery order changed contradiction")
	}
}
