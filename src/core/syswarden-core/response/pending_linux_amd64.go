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
	if current == nil || pending.reviewOnly || pending.phase != started {
		return ErrApproval
	}
	q, basis, sameInputs := watchIncident(q, basis)
	history := watchHistory(directory, q.Trust.Expected)
	if sameInputs == nil || history == nil {
		return ErrApproval
	}
	first, start, err := current()
	if err != nil || !sameInputs() || !history() || !first.matches(q, pending, start.Unix()) {
		return ErrApproval
	}
	replayed, err := RecoverReviewed(directory, q, first.ApprovalSHA256, first.HeadSHA256, start.Unix())
	pending.reviewOnly = true
	if err != nil || replayed != pending {
		return ErrApproval
	}
	if _, err := first.IncidentPins.match(q, basis); err != nil {
		return ErrApproval
	}
	last, end, err := current()
	if err != nil || last != first || end.UTC().Before(start.UTC()) || !sameInputs() || !history() ||
		!last.matches(q, pending, end.Unix()) {
		return ErrApproval
	}
	return nil
}
