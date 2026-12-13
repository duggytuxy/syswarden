package incident

import v5 "syswarden-core/contracts/v5"

// Quality describes historical input coverage, never present protection.
// Detail carries a schema-specific basis, representation or reported state.
// Availability describes knowledge of the record's primary observation.
type Quality struct {
	Origin       v5.Field `json:"origin"`
	Clock        v5.Field `json:"clock"`
	Availability string   `json:"availability"`
	Detail       string   `json:"detail"`
	Degraded     bool     `json:"degraded"`
}

func observationGap(o Observation) bool {
	if o.Format != "native" || o.ClockQuality != "synchronized" || o.ObservedAt.State != v5.Present ||
		o.Code.State != v5.Present || o.SourceID.State != v5.Present {
		return true
	}
	if o.SourceID.Value == "syswarden.integrity" {
		switch o.Code.Value {
		case "fim_stale", "fim_overflow", "fim_invalidated", "fim_incomplete", "fim_scan_only":
			return true
		}
	}
	return false
}

// The index is already validated and bind has checked each typed digest.
// Decode only the metadata needed to distinguish a resolved reference from
// unavailable, cached, incomplete or unsynchronized observations.
func (idx recordIndex) quality(ref v5.IncidentRecordReference) Quality {
	unknown := v5.Field{State: v5.Unavailable}
	missing := Quality{Origin: unknown, Clock: unknown, Availability: v5.Missing, Degraded: true}
	record, ok := idx[recordKey{ref.Schema, ref.RecordID}]
	if !ok {
		return missing
	}
	present := func(s string) v5.Field { return v5.Field{State: v5.Present, Value: s} }
	var q Quality
	switch ref.Schema {
	case v5.EventSchema:
		event, err := v5.DecodeEvent(record.Data)
		if err != nil {
			return missing
		}
		q.Origin = event.Provenance.SourceID
		q.Clock = present(event.ClockQuality)
		q.Availability = event.ObservedAt.State
		q.Detail = event.Provenance.Format
		q.Degraded = observationGap(Observation{Format: q.Detail, ClockQuality: event.ClockQuality, SourceID: q.Origin, Code: event.ObservationCode, ObservedAt: event.ObservedAt})
	case v5.NodeSnapshotSchema:
		node, err := v5.DecodeNodeSnapshot(record.Data)
		if err != nil {
			return missing
		}
		q.Origin = present(node.CollectorID)
		q.Clock = node.ClockQuality
		q.Availability = node.ObservedAt.State
		q.Detail = node.Reachability
		q.Degraded = node.Reachability != "reachable"
	case v5.PolicyDecisionSchema:
		decision, err := v5.DecodePolicyDecision(record.Data)
		if err != nil {
			return missing
		}
		q.Origin = present(decision.EvaluatorID)
		q.Clock = present(decision.ClockQuality)
		q.Availability = decision.Verdict.State
	case v5.ActionOutcomeSchema:
		outcome, err := v5.DecodeActionOutcome(record.Data)
		if err != nil {
			return missing
		}
		q.Origin = present(outcome.ReporterID)
		q.Clock = present(outcome.ClockQuality)
		q.Detail = outcome.State
		q.Availability = v5.Present
		switch outcome.State {
		case "pending", "unknown":
			q.Availability = v5.Unavailable
		case "partial":
			q.Availability = v5.Partial
		}
	case v5.ControlSnapshotSchema:
		control, err := v5.DecodeControlSnapshot(record.Data)
		if err != nil {
			return missing
		}
		q.Origin = present(control.ObserverID)
		q.Clock = present(control.ClockQuality)
		q.Detail = control.Basis
		q.Availability = control.State.State
		q.Degraded = control.Basis != "live_verification"
	case v5.EvidenceDescriptorSchema:
		d, err := v5.DecodeEvidenceDescriptor(record.Data)
		if err != nil {
			return missing
		}
		q.Origin = present(d.SourceID)
		q.Clock = present(d.ClockQuality)
		q.Detail = d.Representation
		q.Availability = d.Content.Ref.State
	default:
		return missing
	}
	q.Degraded = q.Degraded || q.Clock.State != v5.Present || q.Clock.Value != "synchronized" || q.Availability != v5.Present
	return q
}
