package incident

import (
	"cmp"
	"encoding/json"
	"os"
	"slices"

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
	review, err := ReviewAlert(in, b.Selected)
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
	digest, err := b.digest(receipt, review)
	if err != nil {
		return AlertExplanation{}, "", err
	}
	return review, digest, nil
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
