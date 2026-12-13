package incident

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	v5 "syswarden-core/contracts/v5"
)

// EvaluationPin identifies an independently authorized pairing to check.
// The policy digest covers the exact definition, including any final newline.
// Never derive expected policy or event inputs from the decision under review.
type EvaluationPin struct {
	Event        v5.IncidentRecordReference `json:"event"`
	Decision     v5.IncidentRecordReference `json:"decision"`
	PolicyRef    string                     `json:"policy_ref"`
	PolicySHA256 string                     `json:"policy_sha256"`
}

// Evaluation reports input equality only. The decision's own classification,
// authorization and any subsequent enforcement remain separate questions.
type Evaluation struct {
	Pin             EvaluationPin `json:"pin"`
	Bound           bool          `json:"bound"`
	EventQuality    Quality       `json:"event_quality"`
	DecisionQuality Quality       `json:"decision_quality"`
}

func validPin(ref v5.IncidentRecordReference, schema string) bool {
	return ref.Schema == schema && validIdentifier(ref.RecordID) && validDigest(ref.SHA256)
}

// EvaluationIncidentID is stable across delivery order and policy revisions
// for the same canonical event. Changing even a timestamp changes its digest.
// The independently validated fields cannot contain the NUL separator.
func EvaluationIncidentID(identity v5.NodeIdentity, event v5.IncidentRecordReference) (string, error) {
	if identity.Validate() != nil || !validPin(event, v5.EventSchema) {
		return "", ErrInvalidPlan
	}
	key := strings.Join([]string{"syswarden/incident/evaluation/v1", identity.ClusterID, identity.NodeID, identity.Epoch,
		event.Schema, event.RecordID, event.SHA256}, "\x00")
	sum := sha256.Sum256([]byte(key))
	return "evaluation." + hex.EncodeToString(sum[:]), nil
}

func validateEvaluations(pins []EvaluationPin, refs map[recordKey]string, outgoing map[recordKey]int) error {
	decisions := make(map[string]bool, len(pins))
	for _, pin := range pins {
		if !validPin(pin.Event, v5.EventSchema) || !validPin(pin.Decision, v5.PolicyDecisionSchema) ||
			!validIdentifier(pin.PolicyRef) || !validDigest(pin.PolicySHA256) || decisions[pin.Decision.RecordID] {
			return ErrInvalidPlan
		}
		decisions[pin.Decision.RecordID] = true
		for _, ref := range []v5.IncidentRecordReference{pin.Event, pin.Decision} {
			if err := pinRecord(refs, ref); err != nil {
				return err
			}
		}
		key := recordKey{pin.Event.Schema, pin.Event.RecordID}
		outgoing[key]++
		if outgoing[key] > MaxFanOut {
			return ErrReplayLimit
		}
	}
	return nil
}

// One immutable policy reference must identify the same bytes across
// planned evaluations and supplemental decisions. Check pins even when
// the corresponding event or decision has not arrived.
func (idx recordIndex) checkPolicies(pins []EvaluationPin) error {
	digests := make(map[string]string, len(pins))
	check := func(ref, digest string) error {
		if previous, ok := digests[ref]; ok && previous != digest {
			return ErrRecordConflict
		}
		digests[ref] = digest
		return nil
	}
	for _, p := range pins {
		if err := check(p.PolicyRef, p.PolicySHA256); err != nil {
			return err
		}
	}
	for _, record := range idx {
		if record.Schema != v5.PolicyDecisionSchema {
			continue
		}
		d, err := v5.DecodePolicyDecision(record.Data)
		if err != nil {
			return ErrInvalidRecord
		}
		if d.PolicyRef.Value != "" {
			if err := check(d.PolicyRef.Value, d.PolicySHA256.Value); err != nil {
				return err
			}
		}
	}
	return nil
}

func (idx recordIndex) evaluate(id v5.NodeIdentity, p EvaluationPin) (Evaluation, error) {
	ev, haveEvent, err := idx.resolve(p.Event, id)
	if err != nil {
		return Evaluation{}, err
	}
	doc, haveDecision, err := idx.resolve(p.Decision, id)
	if err != nil {
		return Evaluation{}, err
	}
	out := Evaluation{Pin: p, EventQuality: idx.quality(p.Event), DecisionQuality: idx.quality(p.Decision)}
	if !haveDecision {
		return out, nil
	}
	d, err := v5.DecodePolicyDecision(doc.Data)
	// A missing event cannot conceal a mismatch visible in the decision.
	if err != nil || d.Input.EventID != p.Event.RecordID || d.Input.EventSHA256 != p.Event.SHA256 ||
		(d.PolicyRef.Value != "" && d.PolicyRef.Value != p.PolicyRef) || (d.PolicySHA256.Value != "" && d.PolicySHA256.Value != p.PolicySHA256) {
		return Evaluation{}, ErrRecordConflict
	}
	if !haveEvent || d.PolicyRef.State != v5.Present || d.PolicySHA256.State != v5.Present {
		return out, nil
	}
	event, err := v5.DecodeEvent(ev.Data)
	if err != nil {
		return Evaluation{}, ErrInvalidRecord
	}
	err = v5.CheckPolicyDecisionBinding(d, v5.DecisionReadContext{
		EventIdentity: ev.Identity, Event: event, PolicyRef: p.PolicyRef, PolicySHA256: p.PolicySHA256,
	})
	if err != nil {
		return Evaluation{}, ErrRecordConflict
	}
	out.Bound = true
	return out, nil
}

func (v *Timeline) correlate(idx recordIndex, pins []EvaluationPin) error {
	if len(pins) == 0 {
		return nil
	}
	positions := make(map[string]int, len(v.Incidents))
	for i, g := range v.Incidents {
		positions[g.ID] = i
	}
	for _, p := range pins {
		id, err := EvaluationIncidentID(v.Identity, p.Event)
		if err != nil {
			return err
		}
		e, err := idx.evaluate(v.Identity, p)
		if err != nil {
			return err
		}
		i, ok := positions[id]
		if !ok {
			i = len(v.Incidents)
			positions[id] = i
			v.Incidents = append(v.Incidents, Incident{ID: id})
		}
		group := &v.Incidents[i]
		group.Evaluations = append(group.Evaluations, e)
		if !e.Bound || e.EventQuality.Degraded || e.DecisionQuality.Degraded {
			group.Degraded = true
			v.Degraded = true
		}
	}
	for i := range v.Incidents {
		e := v.Incidents[i].Evaluations
		sort.Slice(e, func(i, j int) bool { return e[i].Pin.Decision.RecordID < e[j].Pin.Decision.RecordID })
	}
	sort.Slice(v.Incidents, func(i, j int) bool { return v.Incidents[i].ID < v.Incidents[j].ID })
	return nil
}
