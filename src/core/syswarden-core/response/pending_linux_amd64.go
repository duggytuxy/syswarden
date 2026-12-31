//go:build linux && amd64

package response

import (
	"os"
	"time"

	"syswarden-core/incident"
)

// PendingInspection comes from the current authority under the exclusive
// operation lease. Resolve the plan again against the actual target, owner,
// access and recovery evidence. Obtain both pins from independent custody.
type PendingInspection struct {
	IncidentPins               `json:"-"`
	Plan                       Plan       `json:"-"`
	Inspection                 Inspection `json:"-"`
	ApprovalSHA256, HeadSHA256 string     `json:"-"`
}

func (c PendingInspection) matches(q Request, pending Receipt, now int64) bool {
	if now < pending.intentAt || now >= pending.deadline ||
		c.HeadSHA256 != pending.head || c.ApprovalSHA256 != pending.approvalHash ||
		c.Plan != pending.plan || c.PlanSHA256 != pending.planHash || c.IncidentSHA256 != pending.plan.IncidentSHA256 {
		return false
	}
	// Preserve the original inspection for historical replay. Check the
	// current preconditions separately at the new assessment time.
	q.Inspection = c.Inspection
	active, err := q.authorize(now)
	return err == nil && active.plan == c.Plan && active.approvalHash == c.ApprovalSHA256 && active.deadline == pending.deadline
}

// RecheckPendingIncident compares one acknowledged pending attempt with the
// current inspection before any effect. Resolve authority, revocation and
// trusted time at both lookups. Keep the original request and receipt under
// independent custody. Success grants no action, retry or append permission.
func RecheckPendingIncident(directory *os.File, pending Receipt, q Request, basis incident.ResponseBasis, current func() (PendingInspection, time.Time, error)) error {
	if pending.reviewOnly || pending.phase != started {
		return ErrApproval
	}
	_, err := reviewPending(directory, &pending, q, basis, current)
	return err
}

// PendingReview is a private reminder of the original proposal and its
// limits. It contains no target identifiers, receipt or observed effect.
type PendingReview struct {
	Kind, Change, PreservedAccess, Approval, Rollback string   `json:"-"`
	ApprovalUntil, EffectUntil                        int64    `json:"-"`
	Explanation                                       []string `json:"-"`
}

// ReviewPendingAfterRestart reconstructs a pending proposal after loss of
// the in-memory receipt. Resolve the acknowledged head and approval from
// independent custody, authorize the private review and hold the operation
// lease through both fresh inspections. Never use this to resume execution.
func ReviewPendingAfterRestart(directory *os.File, q Request, basis incident.ResponseBasis, current func() (PendingInspection, time.Time, error)) (PendingReview, error) {
	return reviewPending(directory, nil, q, basis, current)
}

func reviewPending(directory *os.File, retained *Receipt, q Request, basis incident.ResponseBasis, current func() (PendingInspection, time.Time, error)) (PendingReview, error) {
	if current == nil {
		return PendingReview{}, ErrApproval
	}
	history := watchHistory(directory, q.Trust.Expected)
	if history == nil {
		return PendingReview{}, ErrApproval
	}
	q, basis, sameInputs := watchIncident(q, basis)
	if sameInputs == nil || !history() {
		return PendingReview{}, ErrApproval
	}
	sameInputs = guardCustody(history, sameInputs)
	first, start, err := current()
	if err != nil || !sameInputs() || retained != nil && !first.matches(q, *retained, start.Unix()) {
		return PendingReview{}, ErrApproval
	}
	pending, err := RecoverReviewed(directory, q, first.ApprovalSHA256, first.HeadSHA256, start.Unix())
	if err != nil || pending.phase != started || !first.matches(q, pending, start.Unix()) {
		return PendingReview{}, ErrApproval
	}
	if retained != nil {
		expected := *retained
		expected.reviewOnly = true
		if expected != pending {
			return PendingReview{}, ErrApproval
		}
	}
	alert, err := first.IncidentPins.match(q, basis)
	if err != nil || !sameInputs() {
		return PendingReview{}, ErrApproval
	}
	preview, err := PreviewPlan(pending.plan)
	if err != nil || preview.PlanSHA256 != first.PlanSHA256 {
		return PendingReview{}, ErrApproval
	}
	last, end, err := current()
	// Only the read-only restart reminder can straddle a second boundary.
	// Revalidate both fresh observations against their own clock. A slow
	// read must restart, and a pending pre-effect check stays exact.
	expected := first
	if retained == nil && end.UTC().Sub(start.UTC()) < time.Second {
		expected.Inspection.ObservedAt = end.Unix()
	}
	if err != nil || last != expected || end.UTC().Before(start.UTC()) || !sameInputs() ||
		!last.matches(q, pending, end.Unix()) {
		return PendingReview{}, ErrApproval
	}
	return PendingReview{
		Kind: pending.plan.Kind, Change: preview.Change, PreservedAccess: preview.PreservedAccess,
		Approval: preview.Approval, Rollback: preview.Rollback, ApprovalUntil: pending.deadline,
		EffectUntil: pending.plan.EffectExpiresAt, Explanation: incidentExplanation(alert),
	}, nil
}
