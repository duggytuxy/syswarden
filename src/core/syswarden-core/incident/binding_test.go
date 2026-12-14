package incident

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func bindingData(t *testing.T, name string) []byte {
	t.Helper()
	root, err := os.OpenRoot("../contracts/v5/testdata")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(data, []byte("\n"))
}

func bindingSamples(t *testing.T, name string) (v5.IncidentRelation, []v5.ResolvedIncidentRecord) {
	t.Helper()
	r, err := v5.DecodeIncidentRelation(bindingData(t, name))
	if err != nil {
		t.Fatal(err)
	}
	id := v5.NodeIdentity{ClusterID: "cluster.fixture.1", NodeID: "node.fixture.1", Epoch: "generation.fixture.1"}
	return r, []v5.ResolvedIncidentRecord{
		{Schema: v5.EventSchema, Identity: id, Data: bindingData(t, "native-ip.json")},
		{Schema: v5.PolicyDecisionSchema, Identity: id, Data: bindingData(t, "decision-block.json")},
		{Schema: v5.EvidenceDescriptorSchema, Identity: id, Data: bindingData(t, "evidence-original.json")},
	}
}

func TestIncidentBindingIndependentAvailability(t *testing.T) {
	for _, name := range []string{"incident-association.json", "incident-contradicted.json", "incident-unresolved.json"} {
		r, records := bindingSamples(t, name)
		for mask := range 8 {
			idx := make(recordIndex)
			for i, record := range records {
				if mask&(1<<i) != 0 {
					if err := idx.add(record, r.Identity); err != nil {
						t.Fatal(err)
					}
				}
			}
			want := Binding{FromResolved: mask&1 != 0, ToResolved: mask&2 != 0}
			if mask&4 != 0 && r.Evidence.Ref.State == v5.Present {
				want.EvidenceResolved = true
				want.CollectorID, want.SourceID = "collector.fixture.1", "source.fixture.1"
				want.Representation, want.ContentState, want.ClockQuality = "original", v5.Present, "unknown"
			}
			if got, err := idx.bind(r); err != nil || got != want {
				t.Fatalf("unexpected binding for %s with mask %d: %+v, %v", name, mask, got, err)
			}
		}
	}
}

func TestIncidentRecordIndexCanonicalDeduplication(t *testing.T) {
	r, records := bindingSamples(t, "incident-association.json")
	idx := make(recordIndex)
	event := records[0]
	original := bytes.Clone(event.Data)
	if err := idx.add(event, r.Identity); err != nil {
		t.Fatal(err)
	}
	clear(event.Data)
	event.Data = append(bytes.Clone(original), '\n')
	if err := idx.add(event, r.Identity); err != nil || len(idx) != 1 {
		t.Fatal("duplicate formatting created another endpoint", err)
	}
	event.Data = bytes.Replace(original, []byte("connection_observed"), []byte("different_observation"), 1)
	if err := idx.add(event, r.Identity); !errors.Is(err, ErrRecordConflict) {
		t.Fatal("conflicting observation accepted", err)
	}
	if !bytes.Equal(idx[recordKey{r.From.Schema, r.From.RecordID}].Data, original) {
		t.Fatal("duplicate or caller mutation replaced the original input")
	}
	// The same ID in a different schema is an independent typed reference.
	other := records[1]
	other.Data = bytes.Replace(other.Data, []byte(r.To.RecordID), []byte(r.From.RecordID), 1)
	if err := idx.add(other, r.Identity); err != nil || len(idx) != 2 {
		t.Fatal("independent typed record collided", err)
	}
	if got, err := idx.bind(r); err != nil || got != (Binding{FromResolved: true}) {
		t.Fatal("typed resolution filled in a missing decision", got, err)
	}
}

func TestIncidentRecordIndexRejectsInvalidInputs(t *testing.T) {
	r, records := bindingSamples(t, "incident-association.json")
	idx := make(recordIndex)
	if err := recordIndex(nil).add(records[0], r.Identity); !errors.Is(err, ErrInvalidRecord) {
		t.Fatal("nil index accepted an endpoint", err)
	}
	other := r.Identity
	other.Epoch = "another"
	for _, record := range []v5.ResolvedIncidentRecord{
		{Identity: other, Schema: v5.EventSchema, Data: records[0].Data},
		{Identity: r.Identity, Schema: "unsupported", Data: records[0].Data},
		{Identity: r.Identity, Schema: v5.EventSchema, Data: records[1].Data},
		{Identity: r.Identity, Schema: v5.EventSchema, Data: append(bytes.Clone(records[0].Data), bytes.Repeat([]byte{' '}, v5.MaxDocumentBytes)...)},
		{Identity: r.Identity, Schema: v5.PolicyDecisionSchema, Data: bytes.Replace(records[1].Data, []byte(r.Identity.Epoch), []byte(other.Epoch), 1)},
	} {
		if err := idx.add(record, r.Identity); !errors.Is(err, ErrInvalidRecord) || len(idx) != 0 {
			t.Fatal("invalid record entered the index", err)
		}
	}
}

func TestIncidentBindingConflictDespiteMissingInputs(t *testing.T) {
	r, records := bindingSamples(t, "incident-association.json")
	for i, record := range records {
		idx := make(recordIndex)
		if err := idx.add(record, r.Identity); err != nil {
			t.Fatal(err)
		}
		altered := r
		wrong := strings.Repeat("0", 64)
		switch i {
		case 0:
			altered.From.SHA256 = wrong
		case 1:
			altered.To.SHA256 = wrong
		case 2:
			altered.Evidence.SHA256.Value = wrong
		}
		if got, err := idx.bind(altered); !errors.Is(err, ErrRecordConflict) || got != (Binding{}) {
			t.Fatal("missing inputs hid a substitution", i, err)
		}
		foreign := r
		foreign.Identity.Epoch = "another"
		if got, err := idx.bind(foreign); !errors.Is(err, ErrRecordConflict) || got != (Binding{}) {
			t.Fatal("cross-epoch binding", i, err)
		}
	}
	// Even an absent descriptor cannot satisfy two conflicting digests.
	r.From = v5.IncidentRecordReference{Schema: v5.EvidenceDescriptorSchema, RecordID: r.Evidence.Ref.Value, SHA256: strings.Repeat("0", 64)}
	if got, err := (recordIndex{}).bind(r); !errors.Is(err, ErrRecordConflict) || got != (Binding{}) {
		t.Fatal("contradictory descriptor references accepted", err)
	}
}

func TestIncidentBindingPreservesDeclaredEvidenceQuality(t *testing.T) {
	r, records := bindingSamples(t, "incident-contradicted.json")
	records[2].Data = bindingData(t, "evidence-unavailable.json")
	ref, err := v5.IncidentRecordReferenceFromJSON(records[2])
	if err != nil {
		t.Fatal(err)
	}
	r.Evidence.Ref.Value, r.Evidence.SHA256.Value = ref.RecordID, ref.SHA256
	idx := make(recordIndex)
	for _, record := range records {
		if err := idx.add(record, r.Identity); err != nil {
			t.Fatal(err)
		}
	}
	got, err := idx.bind(r)
	if err != nil || !got.EvidenceResolved || got.ContentState != v5.Unavailable || !got.FromResolved || !got.ToResolved {
		t.Fatal("unavailable content changed descriptor resolution", got, err)
	}
	r.Support = v5.Field{State: v5.Unavailable}
	for _, state := range []string{v5.Partial, v5.Stale} {
		r.Evidence.Ref.State, r.Evidence.SHA256.State = state, state
		if got, err := idx.bind(r); err != nil || got != (Binding{FromResolved: true, ToResolved: true}) {
			t.Fatal("promoted an incomplete descriptor reference", got, err)
		}
	}
	r.Evidence.SHA256.Value = strings.Repeat("f", 64)
	if got, err := idx.bind(r); !errors.Is(err, ErrRecordConflict) || got != (Binding{}) {
		t.Fatal("stale descriptor hid a conflict", err)
	}
}

func TestIncidentBindingRejectsMixedContentStates(t *testing.T) {
	r, records := bindingSamples(t, "incident-association.json")
	record := records[2]
	d, err := v5.DecodeEvidenceDescriptor(record.Data)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []*v5.Field{&d.Content.Ref, &d.Content.SHA256, &d.Content.SizeBytes} {
		field.State = v5.Stale
		record.Data, err = json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		idx := make(recordIndex)
		if err := idx.add(record, r.Identity); !errors.Is(err, ErrInvalidRecord) || len(idx) != 0 {
			t.Fatal("inconsistent evidence availability entered the index", err)
		}
		field.State = v5.Present
	}
}
