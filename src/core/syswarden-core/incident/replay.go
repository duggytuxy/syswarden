// Package incident projects independently authorized, node-local incident
// claims over an authenticated journal segment. It has no enforcement role.
package incident

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"strings"

	v5 "syswarden-core/contracts/v5"
)

const (
	MaxRelations       = 256
	MaxRecords         = 512
	MaxSources         = 64
	MaxFanOut          = 32
	MaxSupplementBytes = 4 << 20
)

var (
	ErrInvalidPlan  = errors.New("invalid incident replay plan")
	ErrReplayLimit  = errors.New("incident replay limit exceeded")
	ErrUnboundClaim = errors.New("incident claim does not match the authorized plan")
)

// Pin is independently authorized for the exact identity, segment and
// correlation rule. SHA256 covers v5.EncodeIncidentRelation, including both
// endpoint digests, correlator, membership, rule digest, support and evidence.
// Never generate the expected pins from the untrusted claims being replayed.
type Pin struct {
	IncidentID string `json:"incident_id"`
	RelationID string `json:"relation_id"`
	SHA256     string `json:"sha256"`
}

// Input describes a closed replay window. Authenticate the plan, source
// inventory and supplemental records separately. Only the segment supplies
// events. Do not mutate inputs during a call.
type Input struct {
	Identity              v5.NodeIdentity
	Segment               Segment
	RequiredNativeSources []string
	Expected              []Pin
	Evaluations           []EvaluationPin
	Claims                [][]byte
	Records               []v5.ResolvedIncidentRecord
}

// Link preserves the declared assessment, including any contradiction.
// Resolved metadata does not establish access to a payload or causality.
type Link struct {
	FromQuality Quality             `json:"from_quality"`
	ToQuality   Quality             `json:"to_quality"`
	Relation    v5.IncidentRelation `json:"relation"`
	Binding     Binding             `json:"binding"`
}

type Incident struct {
	Evaluations  []Evaluation `json:"evaluations"`
	ID           string       `json:"id"`
	Links        []Link       `json:"links"`
	Missing      []Pin        `json:"missing"`
	Contradicted bool         `json:"contradicted"`
	Degraded     bool         `json:"degraded"`
}

// Timeline is private. Sequence is local journal order, never causal order.
// No timestamp, advisory signal or assessment assigns an incident severity.
type Timeline struct {
	Identity             v5.NodeIdentity `json:"identity"`
	CheckpointSHA256     string          `json:"checkpoint_sha256"`
	Observations         []Observation   `json:"observations"`
	Incidents            []Incident      `json:"incidents"`
	MissingNativeSources []string        `json:"missing_native_sources"`
	Degraded             bool            `json:"degraded"`
}

func validIdentifier(s string) bool {
	if len(s) == 0 || len(s) > v5.MaxIdentifierBytes {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:-", c)) {
			return false
		}
	}
	return true
}

func validDigest(s string) bool {
	if len(s) != 2*sha256.Size || s != strings.ToLower(s) || s == strings.Repeat("0", 2*sha256.Size) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (in Input) checkLimits() error {
	if len(in.Claims) > MaxRelations || len(in.Expected) > MaxRelations || len(in.Evaluations) > MaxRelations-len(in.Expected) || len(in.Records) > MaxRecords || len(in.RequiredNativeSources) > MaxSources {
		return ErrReplayLimit
	}
	remaining := MaxSupplementBytes
	for _, raw := range in.Claims {
		if len(raw) > v5.MaxDocumentBytes || len(raw) > remaining {
			return ErrReplayLimit
		}
		remaining -= len(raw)
	}
	for _, item := range in.Records {
		if len(item.Data) > v5.MaxDocumentBytes || len(item.Data) > remaining {
			return ErrReplayLimit
		}
		remaining -= len(item.Data)
	}
	return nil
}

func (in Input) plan() (map[string]Pin, map[string]bool, error) {
	if in.Identity.Validate() != nil || (len(in.Expected) == 0 && len(in.Evaluations) == 0) || len(in.RequiredNativeSources) == 0 {
		return nil, nil, ErrInvalidPlan
	}
	expected := make(map[string]Pin, len(in.Expected))
	for _, pin := range in.Expected {
		if !validIdentifier(pin.IncidentID) || !validIdentifier(pin.RelationID) || !validDigest(pin.SHA256) {
			return nil, nil, ErrInvalidPlan
		}
		if _, duplicate := expected[pin.RelationID]; duplicate {
			return nil, nil, ErrInvalidPlan
		}
		expected[pin.RelationID] = pin
	}
	sources := make(map[string]bool, len(in.RequiredNativeSources))
	for _, id := range in.RequiredNativeSources {
		if !validIdentifier(id) || sources[id] {
			return nil, nil, ErrInvalidPlan
		}
		sources[id] = true
	}
	return expected, sources, nil
}

// Compare claims to one another even when the referenced document is
// absent. Missing records cannot hide conflicting digests for a typed ID.
func pinRecord(refs map[recordKey]string, ref v5.IncidentRecordReference) error {
	key := recordKey{schema: ref.Schema, id: ref.RecordID}
	if prior, ok := refs[key]; ok && prior != ref.SHA256 {
		return ErrRecordConflict
	}
	refs[key] = ref.SHA256
	return nil
}

func pinReferences(refs map[recordKey]string, r v5.IncidentRelation) error {
	items := []v5.IncidentRecordReference{r.From, r.To}
	if r.Evidence.Ref.Value != "" {
		items = append(items, v5.IncidentRecordReference{Schema: v5.EvidenceDescriptorSchema, RecordID: r.Evidence.Ref.Value, SHA256: r.Evidence.SHA256.Value})
	}
	for _, ref := range items {
		if err := pinRecord(refs, ref); err != nil {
			return err
		}
	}
	return nil
}

func (in Input) relations(expected map[string]Pin) (map[string]v5.IncidentRelation, error) {
	found := make(map[string]v5.IncidentRelation, len(in.Claims))
	outgoing := make(map[recordKey]int)
	refs := make(map[recordKey]string)
	rules := make(map[string]string)
	for _, raw := range in.Claims {
		r, err := v5.DecodeIncidentRelation(raw)
		if err != nil || r.Identity != in.Identity {
			return nil, ErrUnboundClaim
		}
		pin, ok := expected[r.RelationID]
		if !ok || pin.IncidentID != r.IncidentID {
			return nil, ErrUnboundClaim
		}
		encoded, err := v5.EncodeIncidentRelation(r)
		sum := sha256.Sum256(encoded)
		if err != nil || hex.EncodeToString(sum[:]) != pin.SHA256 {
			return nil, ErrUnboundClaim
		}
		if _, duplicate := found[r.RelationID]; duplicate {
			continue
		}
		if err := pinReferences(refs, r); err != nil {
			return nil, err
		}
		if prior, ok := rules[r.RuleRef]; ok && prior != r.RuleSHA256 {
			return nil, ErrRecordConflict
		}
		rules[r.RuleRef] = r.RuleSHA256
		source := recordKey{schema: r.From.Schema, id: r.From.RecordID}
		outgoing[source]++
		if outgoing[source] > MaxFanOut {
			return nil, ErrReplayLimit
		}
		found[r.RelationID] = r
	}
	if err := validateEvaluations(in.Evaluations, refs, outgoing); err != nil {
		return nil, err
	}
	return found, nil
}

func (in Input) index(events []journalEntry) (recordIndex, error) {
	idx := make(recordIndex, len(events)+len(in.Records))
	for _, entry := range events {
		item := v5.ResolvedIncidentRecord{Schema: v5.EventSchema, Identity: in.Identity, Data: entry.payload}
		// readSegment verified the exact payload and rejected ID conflicts.
		idx[recordKey{entry.Ref.Schema, entry.Ref.RecordID}] = item
	}
	for _, item := range in.Records {
		if item.Schema == v5.EventSchema {
			return nil, ErrInvalidRecord
		}
		if err := idx.add(item, in.Identity); err != nil {
			return nil, err
		}
	}
	return idx, nil
}

func (timeline *Timeline) observe(events []journalEntry, missing map[string]bool) {
	for _, entry := range events {
		o := entry.Observation
		timeline.Observations = append(timeline.Observations, o)
		if o.Format == "native" && o.SourceID.State == v5.Present {
			delete(missing, o.SourceID.Value)
		}
		timeline.Degraded = timeline.Degraded || observationGap(o)
	}
	for name := range missing {
		timeline.MissingNativeSources = append(timeline.MissingNativeSources, name)
	}
	slices.Sort(timeline.MissingNativeSources)
	timeline.Degraded = timeline.Degraded || len(missing) > 0
}

func (incident *Incident) add(r v5.IncidentRelation, b Binding, from, to Quality) {
	incident.Links = append(incident.Links, Link{Relation: r, Binding: b, FromQuality: from, ToQuality: to})
	if r.Support.Value == "contradicting" {
		incident.Contradicted = true
	}
	if from.Degraded || to.Degraded || !b.FromResolved || !b.ToResolved || !b.EvidenceResolved || b.ContentState != v5.Present ||
		b.ClockQuality != "synchronized" || r.ClockQuality != "synchronized" ||
		r.Support.State != v5.Present || r.Support.Value != "supporting" {
		incident.Degraded = true
	}
}

// Replay never merges by address, timestamp or display name. An absent
// input is a visible gap. A contradiction in an assessment remains visible.
// Conflicting identities, unbound claims and exhausted budgets fail the
// entire projection. No arrival-order prefix is released on error.
func Replay(in Input) (Timeline, error) {
	if err := in.checkLimits(); err != nil {
		return Timeline{}, err
	}
	expected, missing, err := in.plan()
	if err != nil {
		return Timeline{}, err
	}
	events, err := readSegment(in.Segment, in.Identity)
	if err != nil {
		return Timeline{}, err
	}
	return in.project(events, expected, missing)
}

// project consumes the entries from one authenticated read. The caller
// owns both plan maps, including the source inventory reduced by observe.
func (in Input) project(events []journalEntry, expected map[string]Pin, missing map[string]bool) (Timeline, error) {
	claims, err := in.relations(expected)
	if err != nil {
		return Timeline{}, err
	}
	idx, err := in.index(events)
	if err != nil {
		return Timeline{}, err
	}
	if err := idx.checkPolicies(in.Evaluations); err != nil {
		return Timeline{}, err
	}
	view := Timeline{Identity: in.Identity, CheckpointSHA256: in.Segment.Expected.PreviousSHA256}
	view.observe(events, missing)
	pins := slices.Clone(in.Expected)
	sort.Slice(pins, func(i, j int) bool {
		if pins[i].IncidentID != pins[j].IncidentID {
			return pins[i].IncidentID < pins[j].IncidentID
		}
		return pins[i].RelationID < pins[j].RelationID
	})
	for _, pin := range pins {
		if len(view.Incidents) == 0 || view.Incidents[len(view.Incidents)-1].ID != pin.IncidentID {
			view.Incidents = append(view.Incidents, Incident{ID: pin.IncidentID})
		}
		group := &view.Incidents[len(view.Incidents)-1]
		r, ok := claims[pin.RelationID]
		if !ok {
			group.Missing = append(group.Missing, pin)
			group.Degraded = true
		} else {
			b, err := idx.bind(r)
			if err != nil {
				return Timeline{}, err
			}
			group.add(r, b, idx.quality(r.From), idx.quality(r.To))
		}
		view.Degraded = view.Degraded || group.Degraded
	}
	if err := view.correlate(idx, in.Evaluations); err != nil {
		return Timeline{}, err
	}
	return view, nil
}
