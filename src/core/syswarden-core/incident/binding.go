package incident

import (
	"bytes"
	"errors"

	v5 "syswarden-core/contracts/v5"
)

var (
	ErrInvalidRecord  = errors.New("invalid or out-of-scope incident record")
	ErrRecordConflict = errors.New("conflicting incident record or reference")
)

// Binding describes the ordered inputs resolved for one relation. Resolving a
// descriptor says nothing about access to, or verification of, its payload.
type Binding struct {
	FromResolved     bool   `json:"from_resolved"`
	ToResolved       bool   `json:"to_resolved"`
	EvidenceResolved bool   `json:"evidence_resolved"`
	CollectorID      string `json:"collector_id"`
	SourceID         string `json:"source_id"`
	Representation   string `json:"representation"`
	// v5 requires identical states for the content reference, digest and size.
	ContentState string `json:"content_state"`
	ClockQuality string `json:"clock_quality"`
}

type recordKey struct{ schema, id string }
type recordIndex map[recordKey]v5.ResolvedIncidentRecord

// The caller bounds the entire input before indexing, including duplicates.
// Each retained document is separately bounded by the v5 endpoint codec.
func (idx recordIndex) add(record v5.ResolvedIncidentRecord, identity v5.NodeIdentity) error {
	if idx == nil || record.Identity != identity {
		return ErrInvalidRecord
	}
	ref, err := v5.IncidentRecordReferenceFromJSON(record)
	if err != nil {
		return ErrInvalidRecord
	}
	key := recordKey{ref.Schema, ref.RecordID}
	if previous, ok := idx[key]; ok {
		// Compare canonical references, preserving the first exact bytes even
		// when a later input uses different JSON whitespace or member order.
		prior, err := v5.IncidentRecordReferenceFromJSON(previous)
		if err != nil || prior != ref || previous.Identity != identity {
			return ErrRecordConflict
		}
		return nil
	}
	record.Data = bytes.Clone(record.Data)
	idx[key] = record
	return nil
}

// Check every available input independently. An absent endpoint must not hide
// a substitution at the other endpoint or in the evidence descriptor.
func (idx recordIndex) resolve(ref v5.IncidentRecordReference, identity v5.NodeIdentity) (v5.ResolvedIncidentRecord, bool, error) {
	record, ok := idx[recordKey{ref.Schema, ref.RecordID}]
	if !ok {
		return v5.ResolvedIncidentRecord{}, false, nil
	}
	actual, err := v5.IncidentRecordReferenceFromJSON(record)
	if err != nil {
		return v5.ResolvedIncidentRecord{}, false, ErrInvalidRecord
	}
	if record.Identity != identity || actual != ref {
		return v5.ResolvedIncidentRecord{}, false, ErrRecordConflict
	}
	return record, true, nil
}

// bind requires the caller to have independently pinned the relation, scope
// and rule. It resolves inputs without endorsing a claim or inferring causality.
func (idx recordIndex) bind(r v5.IncidentRelation) (Binding, error) {
	if err := r.Validate(); err != nil {
		return Binding{}, ErrInvalidRecord
	}
	from, haveFrom, err := idx.resolve(r.From, r.Identity)
	if err != nil {
		return Binding{}, err
	}
	to, haveTo, err := idx.resolve(r.To, r.Identity)
	if err != nil {
		return Binding{}, err
	}
	out := Binding{FromResolved: haveFrom, ToResolved: haveTo}
	if r.Evidence.Ref.Value == "" {
		return out, nil
	}
	ref := v5.IncidentRecordReference{
		Schema: v5.EvidenceDescriptorSchema, RecordID: r.Evidence.Ref.Value, SHA256: r.Evidence.SHA256.Value,
	}
	for _, endpoint := range []v5.IncidentRecordReference{r.From, r.To} {
		if endpoint.Schema == ref.Schema && endpoint.RecordID == ref.RecordID && endpoint.SHA256 != ref.SHA256 {
			return Binding{}, ErrRecordConflict
		}
	}
	record, ok, err := idx.resolve(ref, r.Identity)
	if err != nil {
		return Binding{}, err
	}
	if !ok || r.Evidence.Ref.State != v5.Present {
		return out, nil
	}
	d, err := v5.DecodeEvidenceDescriptor(record.Data)
	if err != nil {
		return Binding{}, ErrInvalidRecord
	}
	if haveFrom && haveTo {
		err = v5.CheckIncidentRelationBinding(r, v5.IncidentReadContext{
			ExpectedIdentity: from.Identity, RelationID: r.RelationID, IncidentID: r.IncidentID,
			RuleRef: r.RuleRef, RuleSHA256: r.RuleSHA256, From: from, To: to, Evidence: d,
		})
		if err != nil {
			return Binding{}, ErrRecordConflict
		}
	}
	out.EvidenceResolved = true
	out.CollectorID, out.SourceID = d.CollectorID, d.SourceID
	out.Representation, out.ContentState, out.ClockQuality = d.Representation, d.Content.Ref.State, d.ClockQuality
	return out, nil
}
