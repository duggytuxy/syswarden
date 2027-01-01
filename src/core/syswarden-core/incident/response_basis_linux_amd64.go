package incident

import (
	"cmp"
	"encoding/json"
	"os"
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

const responseBasisDomain = "syswarden/response-basis/v1\x00"

// ResponseBasis borrows a private journal directory, independently authorized
// replay plan and authenticated supplemental inputs. Keep the directory open
// and all inputs immutable during Replay. The caller must authorize each read.
type ResponseBasis struct {
	Directory             *os.File                    `json:"-"`
	Name                  string                      `json:"-"`
	Trust                 v5.JournalExportContext     `json:"-"`
	Selected              EvaluationPin               `json:"-"`
	RequiredNativeSources []string                    `json:"-"`
	Expected              []Pin                       `json:"-"`
	Evaluations           []EvaluationPin             `json:"-"`
	Claims                [][]byte                    `json:"-"`
	Records               []v5.ResolvedIncidentRecord `json:"-"`
	custody               *journal.CustodiedWindow
}

// WithCustody restricts a copy to the latest committed publication.
// An invalid or unavailable custody source always refuses the replay.
// Keep the original basis for separately authorized historical review.
func (b ResponseBasis) WithCustody(source journal.CustodiedWindow) ResponseBasis {
	b.custody = &source
	return b
}

// WatchPublication checks the selected journal files around external
// lookups. A custodied review also requires the same ledger and current
// authority on every check. Stop on nil or false. Replay remains required.
func (b ResponseBasis) WatchPublication() func() bool {
	directory, name := b.Directory, b.Name
	publication, err := journal.ObservePublication(directory, name)
	if err != nil {
		return nil
	}
	same := func() bool { return publication.Matches(directory, name) }
	if b.custody == nil {
		return same
	}
	current := b.custody.WatchHead(b.Trust)
	if current == nil || !same() {
		return nil
	}
	return func() bool { return same() && current() && same() }
}

// Replay rebuilds one bound historical alert and its incident digest from
// the same locked journal read. Other gaps and contradictions remain visible.
// The digest grants no permission and says nothing about action execution.
func (b ResponseBasis) Replay() (AlertExplanation, string, error) {
	return b.replay(time.Time{})
}

// ReplayAtIssue checks the entire response window against the signed plan's
// issue time. Even another event or decision can change the gap counts.
// The sensor observation clock cannot establish receipt or causal order.
func (b ResponseBasis) ReplayAtIssue(issuedAt int64) (AlertExplanation, string, error) {
	if issuedAt <= 0 || issuedAt > 253402300799 {
		return AlertExplanation{}, "", ErrInvalidPlan
	}
	return b.replay(time.Unix(issuedAt, 0))
}

func (b ResponseBasis) replay(issued time.Time, linked ...v5.IncidentRecordReference) (AlertExplanation, string, error) {
	in := Input{
		Identity:              b.Trust.Source.Anchor.Cursor.Identity,
		RequiredNativeSources: b.RequiredNativeSources, Expected: b.Expected,
		Evaluations: b.Evaluations, Claims: b.Claims, Records: b.Records,
	}
	if err := in.checkLimits(); err != nil {
		return AlertExplanation{}, "", err
	}
	read := journal.ReadBoundWindow
	if b.custody != nil {
		read = b.custody.ReadBoundWindow
	}
	window, receipt, err := read(b.Directory, b.Name, b.Trust)
	if err != nil || !validDigest(receipt) {
		return AlertExplanation{}, "", errReplaySegment
	}
	in.Segment = Segment{
		Data: window.Data, Checkpoint: window.Checkpoint, Signature: window.Signature,
		Context: b.Trust.Source, Expected: b.Trust.ExpectedNext,
	}
	timeline, err := Replay(in)
	if err != nil {
		return AlertExplanation{}, "", err
	}
	review, err := timeline.reviewAlert(in, b.Selected)
	if err != nil {
		return AlertExplanation{}, "", err
	}
	if !review.Bound {
		return AlertExplanation{}, "", ErrUnboundClaim
	}
	checkpoint, err := v5.DecodeJournalCheckpoint(window.Checkpoint)
	if err != nil {
		return AlertExplanation{}, "", errReplaySegment
	}
	// The receipt already commits to the complete signed checkpoint.
	review.CheckpointAt = checkpoint.RecordedAt
	if !issued.IsZero() && !timeline.availableBy(issued, checkpoint.RecordedAt, in.Records, linked...) {
		return AlertExplanation{}, "", ErrInvalidPlan
	}
	digest, err := b.digest(receipt, review)
	if err != nil {
		return AlertExplanation{}, "", err
	}
	return review, digest, nil
}

// Compare declared collection times only after authenticated replay. A
// missing input has no time to compare and remains visible as a gap.
func (t Timeline) availableBy(issued time.Time, checkpoint string, records []v5.ResolvedIncidentRecord, linked ...v5.IncidentRecordReference) bool {
	sealed, err := time.Parse(time.RFC3339Nano, checkpoint)
	if err != nil || sealed.After(issued) {
		return false
	}
	// A receipt is part of the signed journal. The corresponding input
	// cannot first arrive after the checkpoint or its own evaluation.
	refs := make(map[recordKey]string, len(t.Observations))
	// A separately selected outcome or observation cannot change the
	// meaning of a typed reference in history. Do not fill missing
	// historical inputs with current records.
	for _, ref := range linked {
		if pinRecord(refs, ref) != nil {
			return false
		}
	}
	available := make(map[recordKey]time.Time, len(t.Observations)+len(records))
	for _, event := range t.Observations {
		at, err := time.Parse(time.RFC3339Nano, event.ReceivedAt)
		if err != nil || at.After(sealed) || pinRecord(refs, event.Ref) != nil {
			return false
		}
		available[recordKey{v5.EventSchema, event.Ref.RecordID}] = at
	}
	descriptors := make(map[string]v5.EvidenceDescriptor)
	for _, record := range records {
		id, stamp, err := recordTime(record, refs, available, descriptors)
		at, parseErr := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || parseErr != nil || at.After(issued) {
			return false
		}
		key := recordKey{record.Schema, id}
		if _, selected := refs[key]; selected {
			ref, err := v5.IncidentRecordReferenceFromJSON(record)
			if err != nil || pinRecord(refs, ref) != nil {
				return false
			}
		}
		available[key] = at
	}
	// A derived or redacted descriptor pins its own parent separately
	// from the incident relationship. Compare after indexing the complete
	// window so delivery order cannot hide a later or substituted parent.
	for id, child := range descriptors {
		if child.Parent.Ref.State != v5.Present {
			continue
		}
		// An absent parent has no collection time, but children and
		// relationships must still agree on the descriptor digest.
		ref := v5.IncidentRecordReference{Schema: v5.EvidenceDescriptorSchema,
			RecordID: child.Parent.Ref.Value, SHA256: child.Parent.SHA256.Value}
		if pinRecord(refs, ref) != nil {
			return false
		}
		parent, ok := descriptors[child.Parent.Ref.Value]
		if !ok {
			continue
		}
		collected := available[recordKey{v5.EvidenceDescriptorSchema, id}]
		if available[recordKey{v5.EvidenceDescriptorSchema, parent.EvidenceID}].After(collected) ||
			v5.CheckEvidenceParentBinding(child, parent) != nil {
			return false
		}
	}
	// Replay already verified each present input's digest. Compare only
	// that relationship's typed inputs, regardless of delivery order.
	for _, group := range t.Incidents {
		// A missing event has no receipt time. Its expected digest
		// must still agree with every supplemental decision input.
		for _, evaluation := range group.Evaluations {
			if pinRecord(refs, evaluation.Pin.Event) != nil {
				return false
			}
		}
		for _, link := range group.Links {
			r := link.Relation
			at, err := time.Parse(time.RFC3339Nano, r.RecordedAt)
			if err != nil || at.After(issued) || pinReferences(refs, r) != nil ||
				available[recordKey{r.From.Schema, r.From.RecordID}].After(at) ||
				available[recordKey{r.To.Schema, r.To.RecordID}].After(at) ||
				available[recordKey{v5.EvidenceDescriptorSchema, r.Evidence.Ref.Value}].After(at) {
				return false
			}
		}
	}
	return true
}

func recordTime(record v5.ResolvedIncidentRecord, refs map[recordKey]string,
	available map[recordKey]time.Time, descriptors map[string]v5.EvidenceDescriptor,
) (string, string, error) {
	switch record.Schema {
	case v5.PolicyDecisionSchema:
		v, err := v5.DecodePolicyDecision(record.Data)
		if err != nil {
			return "", "", err
		}
		event := v5.IncidentRecordReference{Schema: v5.EventSchema, RecordID: v.Input.EventID, SHA256: v.Input.EventSHA256}
		if pinRecord(refs, event) != nil {
			return "", "", ErrInvalidPlan
		}
		if receipt, ok := available[recordKey{event.Schema, event.RecordID}]; ok {
			evaluated, err := time.Parse(time.RFC3339Nano, v.EvaluatedAt)
			if err != nil || evaluated.Before(receipt) {
				return "", "", ErrInvalidPlan
			}
		}
		return v.DecisionID, v.EvaluatedAt, nil
	case v5.NodeSnapshotSchema:
		v, err := v5.DecodeNodeSnapshot(record.Data)
		return v.SnapshotID, v.CollectedAt, err
	case v5.ControlSnapshotSchema:
		v, err := v5.DecodeControlSnapshot(record.Data)
		return v.SnapshotID, v.CollectedAt, err
	case v5.ActionOutcomeSchema:
		v, err := v5.DecodeActionOutcome(record.Data)
		return v.OutcomeID, v.RecordedAt, err
	case v5.EvidenceDescriptorSchema:
		v, err := v5.DecodeEvidenceDescriptor(record.Data)
		if err == nil {
			descriptors[v.EvidenceID] = v
		}
		return v.EvidenceID, v.CollectedAt, err
	default:
		return "", "", ErrInvalidRecord
	}
}

// ReviewAlert has bounded and validated every item. Relation and decision
// identifiers are unique in their respective plans. All documents share the
// reviewed identity. Hash their original bytes and retain every delivery.
func (b ResponseBasis) digest(receipt string, review AlertExplanation) (string, error) {
	identity := b.Trust.Source.Anchor.Cursor.Identity
	sources := slices.Clone(b.RequiredNativeSources)
	relations := slices.Clone(b.Expected)
	evaluations := slices.Clone(b.Evaluations)
	slices.Sort(sources)
	slices.SortFunc(relations, func(a, b Pin) int { return cmp.Compare(a.RelationID, b.RelationID) })
	slices.SortFunc(evaluations, func(a, b EvaluationPin) int { return cmp.Compare(a.Decision.RecordID, b.Decision.RecordID) })

	type document struct {
		Schema   string          `json:"schema"`
		Identity v5.NodeIdentity `json:"identity"`
		SHA256   string          `json:"sha256"`
	}
	docs := make([]document, 0, len(b.Claims)+len(b.Records))
	for _, claim := range b.Claims {
		docs = append(docs, document{v5.IncidentRelationSchema, identity, proofSHA256(claim)})
	}
	for _, record := range b.Records {
		docs = append(docs, document{record.Schema, record.Identity, proofSHA256(record.Data)})
	}
	slices.SortFunc(docs, func(a, b document) int {
		return cmp.Or(cmp.Compare(a.Schema, b.Schema), cmp.Compare(a.SHA256, b.SHA256))
	})

	// EvaluatedAt stays out of the existing alert JSON. Commit it explicitly.
	data, err := json.Marshal(struct {
		Identity    v5.NodeIdentity  `json:"identity"`
		Receipt     string           `json:"receipt_sha256"`
		Signer      string           `json:"signer_sha256"`
		Selected    EvaluationPin    `json:"selected"`
		Sources     []string         `json:"sources"`
		Relations   []Pin            `json:"relations,omitempty"`
		Evaluations []EvaluationPin  `json:"evaluations"`
		Documents   []document       `json:"documents"`
		Review      AlertExplanation `json:"review"`
		EvaluatedAt string           `json:"evaluated_at"`
	}{
		Identity: identity, Receipt: receipt, Signer: proofSHA256(b.Trust.Source.Authority.PublicKey),
		Selected: b.Selected, Sources: sources, Relations: relations, Evaluations: evaluations,
		Documents: docs, Review: review, EvaluatedAt: review.EvaluatedAt,
	})
	if err != nil {
		return "", ErrInvalidPlan
	}
	digest := proofSHA256(append([]byte(responseBasisDomain), data...))
	if !validDigest(digest) {
		return "", ErrInvalidPlan
	}
	return digest, nil
}
