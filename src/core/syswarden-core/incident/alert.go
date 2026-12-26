package incident

import (
	"slices"

	v5 "syswarden-core/contracts/v5"
)

// AlertExplanation describes one selected historical evaluation. Degraded
// and MissingSources cover the whole window. The other counts are local to
// the selected incident. EvaluatedAt is private and only available for a
// bound decision. No field proves execution or current protection.
type AlertExplanation struct {
	// CheckpointAt is private metadata set only during response replay.
	CheckpointAt                                                       string `json:"-"`
	Observation                                                        Observation
	EvaluatedAt                                                        string `json:"-"`
	IncidentID, CheckpointSHA256                                       string
	Verdict, DecisionSeverity                                          v5.Field
	Bound, Degraded                                                    bool
	Evaluations, Unbound, MissingSources, MissingClaims, Contradicting int
}

// ReviewAlert requires an exact evaluation from the authorized replay plan
// and its journal event. A missing decision remains visible as a coverage gap.
// As with Replay, callers must not mutate the inputs during review.
func ReviewAlert(in Input, pin EvaluationPin) (AlertExplanation, error) {
	window, err := Replay(in)
	if err != nil {
		return AlertExplanation{}, err
	}
	return window.reviewAlert(in, pin)
}

func (window Timeline) reviewAlert(in Input, pin EvaluationPin) (AlertExplanation, error) {
	id, err := EvaluationIncidentID(window.Identity, pin.Event)
	if err != nil {
		return AlertExplanation{}, err
	}
	i := slices.IndexFunc(window.Incidents, func(g Incident) bool { return g.ID == id })
	if i < 0 {
		return AlertExplanation{}, ErrInvalidPlan
	}
	group := window.Incidents[i]
	selected := slices.IndexFunc(group.Evaluations, func(e Evaluation) bool { return e.Pin == pin })
	if selected < 0 {
		return AlertExplanation{}, ErrInvalidPlan
	}
	event := slices.IndexFunc(window.Observations, func(o Observation) bool { return o.Ref == pin.Event })
	if event < 0 {
		return AlertExplanation{}, ErrUnboundClaim
	}
	out := AlertExplanation{
		Observation: window.Observations[event], IncidentID: id, CheckpointSHA256: window.CheckpointSHA256,
		Bound: group.Evaluations[selected].Bound, Degraded: window.Degraded,
		Evaluations: len(group.Evaluations), MissingSources: len(window.MissingNativeSources), MissingClaims: len(group.Missing),
	}
	for _, e := range group.Evaluations {
		if !e.Bound {
			out.Unbound++
		}
	}
	for _, link := range group.Links {
		if link.Relation.Support.Value == "contradicting" {
			out.Contradicting++
		}
	}

	// Replay validates the binding. Resolve the exact supplemental record
	// separately because even a present decision can report a missing verdict.
	idx, err := in.index(nil)
	if err != nil {
		return AlertExplanation{}, err
	}
	doc, present, err := idx.resolve(pin.Decision, window.Identity)
	if err != nil {
		return AlertExplanation{}, err
	}
	if !out.Bound {
		field := v5.Field{State: v5.Missing}
		if present {
			field.State = v5.Unavailable
		}
		out.Verdict, out.DecisionSeverity = field, field
		return out, nil
	}
	decision, err := v5.DecodePolicyDecision(doc.Data)
	if !present || err != nil {
		return AlertExplanation{}, ErrInvalidRecord
	}
	out.EvaluatedAt = decision.EvaluatedAt
	out.Verdict, out.DecisionSeverity = decision.Verdict, decision.Severity
	return out, nil
}
