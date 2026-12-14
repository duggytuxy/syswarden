package incident

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

// Only synthetic tests derive the trusted side from local fixture bytes.
func addReplayClaim(t *testing.T, in *Input, r v5.IncidentRelation) {
	t.Helper()
	raw, err := v5.EncodeIncidentRelation(r)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	in.Expected = append(in.Expected, Pin{IncidentID: r.IncidentID, RelationID: r.RelationID, SHA256: hex.EncodeToString(sum[:])})
	in.Claims = append(in.Claims, raw)
}

func replayFixture(t *testing.T) Input {
	t.Helper()
	segment := replaySegmentFixture(t)
	id := segment.Context.Anchor.Cursor.Identity
	in := Input{Identity: id, Segment: segment, RequiredNativeSources: []string{"sensor.fixture.1"}, Records: []v5.ResolvedIncidentRecord{
		{Identity: id, Schema: v5.PolicyDecisionSchema, Data: bindingData(t, "decision-block.json")},
		{Identity: id, Schema: v5.EvidenceDescriptorSchema, Data: bindingData(t, "evidence-original.json")},
	}}
	for _, name := range []string{"incident-association.json", "incident-contradicted.json", "incident-unresolved.json"} {
		r, err := v5.DecodeIncidentRelation(bindingData(t, name))
		if err != nil {
			t.Fatal(err)
		}
		addReplayClaim(t, &in, r)
	}
	return in
}

func replayCheck(t *testing.T, in Input) Timeline {
	t.Helper()
	got, err := Replay(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.Identity != in.Identity || got.CheckpointSHA256 != in.Segment.Expected.PreviousSHA256 {
		t.Fatal("projection lost its checkpoint scope")
	}
	return got
}

func TestReplayIndependentOrderAndContradictions(t *testing.T) {
	in := replayFixture(t)
	got := replayCheck(t, in)
	if !got.Degraded || len(got.MissingNativeSources) != 0 || len(got.Observations) != 2 || len(got.Incidents) != 1 {
		t.Fatal("unexpected coverage")
	}
	group := got.Incidents[0]
	if !group.Contradicted || !group.Degraded || len(group.Links) != 3 || len(group.Missing) != 0 {
		t.Fatal("lost contrary evidence")
	}
	for i, link := range group.Links {
		if link.Relation.RelationID != in.Expected[i].RelationID || !link.Binding.FromResolved || !link.Binding.ToResolved ||
			link.Binding.EvidenceResolved != (i != 2) {
			t.Fatalf("incorrect resolution at %d", i)
		}
	}
	if group.Links[0].Relation.Support.Value != "supporting" || group.Links[1].Relation.Support.Value != "contradicting" ||
		group.Links[2].Relation.Support.State != v5.Unavailable {
		t.Fatal("collapsed support assessments")
	}
	original, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"address", "subject", "action_ref", "severity", "payload", "public_key", "signature"} {
		if bytes.Contains(original, []byte(`"`+field+`":`)) {
			t.Fatal("private raw data or verdict exposed", field)
		}
	}
	in.Claims = append(in.Claims, append(bytes.Clone(in.Claims[0]), '\n'))
	in.Records = append(in.Records, in.Records[1])
	slices.Reverse(in.Claims)
	slices.Reverse(in.Expected)
	slices.Reverse(in.Records)
	again, err := json.Marshal(replayCheck(t, in))
	if err != nil || !bytes.Equal(again, original) {
		t.Fatal("reordering or repeated records changed the view", err)
	}
}

func TestReplayMissingClaimsSourcesAndEndpoints(t *testing.T) {
	in := replayFixture(t)
	in.RequiredNativeSources = append(in.RequiredNativeSources, "unseen.z", "unseen.a")
	in.Claims = in.Claims[:1]
	in.Records = nil
	got := replayCheck(t, in)
	group := got.Incidents[0]
	if !got.Degraded || !group.Degraded || group.Contradicted || !slices.Equal(got.MissingNativeSources, []string{"unseen.a", "unseen.z"}) ||
		!slices.Equal(group.Missing, in.Expected[1:]) || len(group.Links) != 1 || group.Links[0].Binding != (Binding{FromResolved: true}) {
		t.Fatal("missing data appeared resolved")
	}
	in.Claims = nil
	empty := replayCheck(t, in)
	if len(empty.Incidents) != 1 || len(empty.Incidents[0].Links) != 0 || !slices.Equal(empty.Incidents[0].Missing, in.Expected) {
		t.Fatal("lost the expected incident with all claims missing")
	}
}

func TestReplayUsesJournalOrderAcrossSkewAndLoss(t *testing.T) {
	in := replayFixture(t)
	event, err := v5.DecodeEvent(bindingData(t, "native-ip.json"))
	if err != nil {
		t.Fatal(err)
	}
	other := event
	other.EventID.Value = "event.fim"
	other.ObservedAt.Value = "2020-12-01T00:00:00Z"
	other.ReceivedAt = "2020-12-02T00:00:00Z"
	other.ClockQuality = "unsynchronized"
	other.Provenance.SourceID.Value = "syswarden.integrity"
	other.ObservationCode.Value = "fim_overflow"
	in.RequiredNativeSources = append(in.RequiredNativeSources, "syswarden.integrity")
	in.Segment = replayWithEvents(t, event, event, other)
	got := replayCheck(t, in)
	if !got.Degraded || len(got.MissingNativeSources) != 0 || len(got.Observations) != 2 || got.Observations[0].Ref.RecordID != event.EventID.Value ||
		got.Observations[1].Sequence != "3" || got.Observations[1].Code.Value != "fim_overflow" || got.Observations[1].ClockQuality != "unsynchronized" {
		t.Fatal("skew overrode journal sequence or concealed sensor loss")
	}
}

func TestReplayPinsAndMembershipFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"duplicate-pin", ErrInvalidPlan}, {"duplicate-source", ErrInvalidPlan}, {"empty-plan", ErrInvalidPlan}, {"source", ErrInvalidPlan},
		{"digest", ErrInvalidPlan}, {"claim", ErrUnboundClaim}, {"membership", ErrUnboundClaim}, {"cross-epoch", ErrUnboundClaim},
		{"substitution", ErrUnboundClaim}, {"unauthorized", ErrUnboundClaim}, {"external-event", ErrInvalidRecord},
		{"missing-conflict", ErrRecordConflict}, {"different-rule", ErrRecordConflict}, {"descriptor-conflict", ErrRecordConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := replayFixture(t)
			r, err := v5.DecodeIncidentRelation(in.Claims[0])
			if err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "duplicate-pin":
				in.Expected = append(in.Expected, in.Expected[0])
			case "duplicate-source":
				in.RequiredNativeSources = append(in.RequiredNativeSources, in.RequiredNativeSources[0])
			case "empty-plan":
				in.Expected = nil
			case "source":
				in.RequiredNativeSources = []string{"../source"}
			case "digest":
				in.Expected[0].SHA256 = strings.Repeat("0", 64)
			case "claim":
				in.Claims[0] = []byte("{}")
			case "membership":
				in.Expected[0].IncidentID = "different.incident"
			case "cross-epoch":
				r.Identity.Epoch = "other"
				in.Claims = nil
				in.Expected = nil
				addReplayClaim(t, &in, r)
			case "substitution":
				in.Claims[0] = bytes.Replace(in.Claims[0], []byte("supporting"), []byte("contradicting"), 1)
			case "unauthorized":
				in.Expected = in.Expected[1:]
			case "external-event":
				in.Records = append(in.Records, v5.ResolvedIncidentRecord{Schema: v5.EventSchema, Identity: in.Identity, Data: bindingData(t, "native-ip.json")})
			default:
				in.Records = nil
				r.RelationID = "another.claim"
				switch tc.name {
				case "missing-conflict":
					r.To.SHA256 = strings.Repeat("1", 64)
				case "different-rule":
					r.RuleSHA256 = strings.Repeat("2", 64)
				case "descriptor-conflict":
					r.Evidence.SHA256.Value = strings.Repeat("3", 64)
				}
				addReplayClaim(t, &in, r)
			}
			got, err := Replay(in)
			if !errors.Is(err, tc.want) || !reflect.DeepEqual(got, Timeline{}) {
				t.Fatal("unexpected failure mode", err)
			}
		})
	}
}

func TestReplayBoundsAndNoPrefixOnFlood(t *testing.T) {
	for _, kind := range []string{"claims", "pins", "records", "sources", "document", "bytes", "fanout"} {
		t.Run(kind, func(t *testing.T) {
			in := replayFixture(t)
			switch kind {
			case "claims":
				in.Claims = make([][]byte, MaxRelations+1)
			case "pins":
				in.Expected = make([]Pin, MaxRelations+1)
			case "records":
				in.Records = make([]v5.ResolvedIncidentRecord, MaxRecords+1)
			case "sources":
				in.RequiredNativeSources = make([]string, MaxSources+1)
			case "document":
				in.Claims[0] = make([]byte, v5.MaxDocumentBytes+1)
			case "bytes":
				data := make([]byte, v5.MaxDocumentBytes)
				for range MaxSupplementBytes / v5.MaxDocumentBytes {
					in.Records = append(in.Records, v5.ResolvedIncidentRecord{Data: data})
				}
			case "fanout":
				r, err := v5.DecodeIncidentRelation(in.Claims[0])
				if err != nil {
					t.Fatal(err)
				}
				for i := len(in.Claims); i <= MaxFanOut; i++ {
					if i == MaxFanOut {
						replayCheck(t, in)
					}
					r.IncidentID = "a.second.incident"
					r.RelationID = "relation." + strconv.Itoa(i)
					addReplayClaim(t, &in, r)
				}
			}
			got, err := Replay(in)
			if !errors.Is(err, ErrReplayLimit) || !reflect.DeepEqual(got, Timeline{}) {
				t.Fatal("flood yielded a partial timeline", err)
			}
		})
	}
}

func TestReplayFullWindow(t *testing.T) {
	in := qualityFixture(t, "complete")
	r, err := v5.DecodeIncidentRelation(in.Claims[0])
	if err != nil {
		t.Fatal(err)
	}
	in.Claims = nil
	in.Expected = nil
	first, _ := replayFixtureEvents(t)
	first.ClockQuality = "synchronized"
	in.RequiredNativeSources = []string{first.Provenance.SourceID.Value}
	events := make([]v5.Event, v5.MaxJournalScanFrames)
	refs := make([]v5.IncidentRecordReference, len(events))
	for i := range events {
		events[i] = first
		events[i].EventID.Value = "event." + strconv.Itoa(i)
		data, e := v5.EncodeEvent(events[i])
		if e != nil {
			t.Fatal(e)
		}
		ref, e := v5.IncidentRecordReferenceFromJSON(v5.ResolvedIncidentRecord{Schema: v5.EventSchema, Identity: in.Identity, Data: data})
		if e != nil {
			t.Fatal(e)
		}
		refs[i] = ref
	}
	in.Segment = replayWithEvents(t, events...)
	for i := MaxRelations - 1; i >= 0; i-- {
		r.From = refs[i]
		r.To = refs[i+MaxRelations]
		r.IncidentID = "incident." + strconv.Itoa(i%8)
		r.RelationID = "relation." + strconv.Itoa(i)
		addReplayClaim(t, &in, r)
	}
	got := replayCheck(t, in)
	if got.Degraded || len(got.Incidents) != 8 || len(got.Observations) != v5.MaxJournalScanFrames {
		t.Fatal("full permitted window lost coverage")
	}
	for i, group := range got.Incidents {
		if group.ID != "incident."+strconv.Itoa(i) || len(group.Links) != MaxRelations/8 {
			t.Fatal("unstable membership or display order")
		}
	}
	// A signer cannot encode a larger checkpoint. Append a well-formed
	// extra frame outside the signed boundary and keep the original anchor.
	payload, err := v5.EncodeEvent(events[0])
	if err != nil {
		t.Fatal(err)
	}
	extra, _, err := v5.EncodeEventJournalFrame(payload, in.Segment.Expected.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	in.Segment.Data = append(in.Segment.Data, extra...)
	if view, err := Replay(in); err == nil || !reflect.DeepEqual(view, Timeline{}) {
		t.Fatal("excess duplicate bypassed the frame budget")
	}
}
