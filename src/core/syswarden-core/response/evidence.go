package response

import "syswarden-core/capsule"

// Evidence binds the historical record to the plan and approval. The caller
// must recheck custody and disclosure authorization before any export.
func (r Receipt) Evidence(redact bool) (capsule.Evidence, error) {
	p := r.plan
	read := func(o Observation) capsule.Observation {
		if o.Event == "" {
			return capsule.Observation{Status: capsule.Missing}
		}
		if redact {
			return capsule.Observation{Status: capsule.Redacted}
		}
		return capsule.Observation{Status: capsule.Present, StateSHA256: o.StateSHA256, EvidenceSHA256: o.EvidenceSHA256}
	}
	e := capsule.Evidence{
		Identity: p.Identity, Scope: p.Scope, ActionID: p.ActionID, AttemptID: p.AttemptID, IncidentID: p.IncidentID,
		IncidentSHA256: p.IncidentSHA256, PolicySHA256: p.PolicySHA256, CatalogSHA256: p.CatalogSHA256,
		PlanSHA256: r.planHash, ApprovalSHA256: r.approvalHash, InputSHA256: r.head,
		BeforeSHA256: p.BeforeSHA256, AfterSHA256: p.AfterSHA256, RollbackSHA256: p.RollbackSHA256,
		ExpiresAt: r.deadline, EffectExpiresAt: p.EffectExpiresAt, State: r.State(),
		Observation: read(r.observed), RollbackResult: capsule.Observation{Status: capsule.NotApplicable},
	}
	if r.rollback.Event != "" {
		e.RollbackResult = capsule.Observation{Status: capsule.Missing}
		if r.phase == RolledBack {
			e.RollbackResult = read(r.rollback)
		}
	}
	if err := e.Validate(); err != nil {
		return capsule.Evidence{}, err
	}
	return e, nil
}
