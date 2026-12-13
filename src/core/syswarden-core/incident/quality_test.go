package incident

import (
	"slices"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func qualityFixture(t *testing.T, kind string) Input {
	t.Helper()
	r, docs := bindingSamples(t, "incident-association.json")
	first, _ := replayFixtureEvents(t)
	first.ClockQuality = "synchronized"
	second := first
	second.EventID.Value = "event.fim"
	second.Provenance.SourceID.Value = "syswarden.integrity"
	second.ObservationCode.Value = "fim_match"
	switch kind {
	case "loss":
		second.ObservationCode.Value = "fim_overflow"
	case "unknown":
		second.ClockQuality = "unknown"
	case "legacy":
		second.ClockQuality = "unknown"
		second.Provenance.Format = "legacy_v4"
		second.Provenance.OriginalSHA256 = v5.Field{State: v5.Present, Value: strings.Repeat("a", 64)}
		second.ObservationCode.Value = "DETECTED"
		second.Layer = v5.Field{State: v5.Unavailable}
	}
	in := Input{Identity: r.Identity, RequiredNativeSources: []string{"sensor.fixture.1", "syswarden.integrity"}, Segment: replayWithEvents(t, first, second)}
	reference := func(doc v5.ResolvedIncidentRecord) v5.IncidentRecordReference {
		ref, err := v5.IncidentRecordReferenceFromJSON(doc)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	eventRef := func(e v5.Event) v5.IncidentRecordReference {
		raw, err := v5.EncodeEvent(e)
		if err != nil {
			t.Fatal(err)
		}
		return reference(v5.ResolvedIncidentRecord{Schema: v5.EventSchema, Identity: r.Identity, Data: raw})
	}
	r.From, r.To = eventRef(first), eventRef(second)
	if kind == "control" {
		control := v5.ResolvedIncidentRecord{Schema: v5.ControlSnapshotSchema, Identity: r.Identity, Data: bindingData(t, "control-unavailable.json")}
		snapshot, err := v5.DecodeControlSnapshot(control.Data)
		if err != nil {
			t.Fatal(err)
		}
		snapshot.ClockQuality = "synchronized"
		control.Data, err = v5.EncodeControlSnapshot(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		in.Records = append(in.Records, control)
		r.To = reference(control)
	}
	d, err := v5.DecodeEvidenceDescriptor(docs[2].Data)
	if err != nil {
		t.Fatal(err)
	}
	d.ClockQuality = "synchronized"
	docs[2].Data, err = v5.EncodeEvidenceDescriptor(d)
	if err != nil {
		t.Fatal(err)
	}
	in.Records = append(in.Records, docs[2])
	r.Evidence.SHA256.Value = reference(docs[2]).SHA256
	r.ClockQuality = "synchronized"
	addReplayClaim(t, &in, r)
	return in
}

func TestReplayPropagatesEndpointGaps(t *testing.T) {
	for _, kind := range []string{"complete", "loss", "unknown", "legacy", "control"} {
		t.Run(kind, func(t *testing.T) {
			got := replayCheck(t, qualityFixture(t, kind))
			link := got.Incidents[0].Links[0]
			want := kind != "complete"
			if !link.Binding.ToResolved || got.Degraded != want || got.Incidents[0].Degraded != want || link.FromQuality.Degraded || link.ToQuality.Degraded != want {
				t.Fatal("resolved endpoint concealed a coverage gap")
			}
			if kind == "control" && (link.ToQuality.Detail != "unavailable" || link.ToQuality.Availability != v5.Unavailable) {
				t.Fatal("historical control basis lost")
			}
			if kind == "legacy" {
				if got.Observations[1].Format != "legacy_v4" || !slices.Equal(got.MissingNativeSources, []string{"syswarden.integrity"}) {
					t.Fatal("legacy label counted as native")
				}
			} else if len(got.MissingNativeSources) != 0 {
				t.Fatal("native source dropped")
			}
		})
	}
}

func TestReplayHistoricalQuality(t *testing.T) {
	for _, tc := range []struct{ name, schema, availability, detail string }{
		{"node-reachable.json", v5.NodeSnapshotSchema, v5.Present, "reachable"},
		{"decision-unavailable.json", v5.PolicyDecisionSchema, v5.Unavailable, ""},
		{"action-unknown.json", v5.ActionOutcomeSchema, v5.Unavailable, "unknown"},
		{"action-failed.json", v5.ActionOutcomeSchema, v5.Present, "failed"},
		{"control-cached.json", v5.ControlSnapshotSchema, v5.Stale, "cached"},
		{"evidence-unavailable.json", v5.EvidenceDescriptorSchema, v5.Unavailable, "original"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := bindingSamples(t, "incident-association.json")
			doc := v5.ResolvedIncidentRecord{Schema: tc.schema, Identity: r.Identity, Data: bindingData(t, tc.name)}
			ref, err := v5.IncidentRecordReferenceFromJSON(doc)
			if err != nil {
				t.Fatal(err)
			}
			idx := make(recordIndex)
			if err = idx.add(doc, r.Identity); err != nil {
				t.Fatal(err)
			}
			q := idx.quality(ref)
			if q.Detail != tc.detail || q.Availability != tc.availability || q.Origin.State != v5.Present ||
				tc.availability != v5.Present && !q.Degraded {
				t.Fatal("lost input state", q.Detail, q.Availability)
			}
		})
	}
}
