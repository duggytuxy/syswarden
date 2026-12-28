//go:build linux && amd64

package response

import (
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
)

// Acknowledge the independently checked expiry first. Then lose the
// acknowledgement for exactly one subsequent step, never a whole suffix.
func disputedAfterExpiry(t *testing.T, kind string, applied bool, terminal Event) *unverifiedAppendCase {
	t.Helper()
	expiry := unverifiedExpiryFixture(t, kind, applied, false)
	c := expiry.outcomeCase
	r := expiry.signed.next
	c.checkpoint(t, c.view.Directory, c.view.Request, r)
	policy := c.pins.UnrelatedSHA256
	o, raw, err := r.PrepareUnverifiedRollbackIntent(policy, outcomeInspection(r, RollbackStarted, policy))
	if err != nil || len(raw) == 0 || fingerprint(raw) != o.EvidenceSHA256 {
		t.Fatal("lost the intent following an unverified expiry", err)
	}
	intent := signedInspectionAppend(t, c, o, raw)
	if terminal == RollbackStarted {
		return intent
	}
	c.checkpoint(t, c.view.Directory, c.view.Request, intent.signed.next)
	if terminal == Failed {
		return disputedFailure(t, c)
	}
	return disputedResult(t, c, false)
}

func TestUnverifiedExpiryRollbackReplaysExactSuccessor(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, applied := range []bool{false, true} {
			for _, terminal := range []Event{RollbackStarted, Failed, RolledBack} {
				c := disputedAfterExpiry(t, kind, applied, terminal)
				r := c.signed.next
				read := c.inspectIntent
				history, rollback := "partial", capsule.Missing
				switch terminal {
				case Failed:
					read, history = c.inspectFailure, "failed"
				case RolledBack:
					read, history, rollback = c.inspectResult, "rolled_back", capsule.Redacted
				}
				for state, digest := range map[string]string{"original_state": r.plan.BeforeSHA256, "effect_present": r.plan.AfterSHA256} {
					calls := 0
					got, err := read(func() (EffectInspection, time.Time, error) {
						i, now, err := c.measure()
						now = now.Add(time.Duration(calls) * time.Second)
						calls++
						i.ObservedAt, i.StateSHA256 = now.Unix(), digest
						return i, now, err
					})
					if err != nil || calls != 2 || got.History != history || got.Kind != kind ||
						!slices.Equal(got.Timeline, c.timeline) || got.EffectUntil != r.plan.EffectExpiresAt ||
						got.ExpiryInspectionState != "effect_present" || got.ObservedState != state ||
						got.ObservedAt != c.at.Unix()+1 || !got.Evidence.ApprovalExpired || !got.Evidence.EffectExpired ||
						got.Evidence.Complete || !got.Evidence.Authentic || got.Evidence.Observation != capsule.Redacted ||
						got.Evidence.RollbackResult != rollback {
						t.Fatal("lost the expiry or inferred a different rollback", kind, applied, terminal, state, err)
					}
				}
				full, err := c.verifier.VerifyReceivedOutcome(c.view.Directory, c.capsule, c.view.Basis, c.files, c.current)
				requireNoOutcome(t, full, err)
				c.refuse(t, c.authorize)
				if got, err := Recover(c.view.Directory, r.plan, r.approvalHash, r.head); err != nil || got != r {
					t.Fatal("replay changed the protected history", err)
				}
				// Neither the signed prefix alone nor the other private
				// measurements can stand in for the expiry inspection.
				index := 0
				if applied {
					index++
				}
				c.files = slices.Delete(c.files, index, index+1)
				pins := &c.pins.InspectionSHA256
				copy(pins[index:], pins[index+1:])
				got, err := read(c.measure)
				requireNoRollbackReview(t, got, err)
			}
		}
	}
}

func TestUnverifiedExpiryRollbackRequiresPreservedAccess(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		c := disputedAfterExpiry(t, kind, true, RollbackStarted)
		r, policy := c.prior, c.pins.UnrelatedSHA256
		check := outcomeInspection(r, RollbackStarted, policy)
		refuse := func(history Receipt, inspection OutcomeInspection) {
			t.Helper()
			if got, raw, err := history.PrepareUnverifiedRollbackIntent(policy, inspection); err != ErrTransition || got != (Observation{}) || raw != nil {
				t.Fatal("unsupported rollback produced a private inspection", err)
			}
		}
		// Ordinary recording remains available. The private document uses
		// the same schema and cannot supply missing verification on replay.
		if o, _, err := r.PrepareOutcome(policy, check); err != nil || o != c.signed.next.rollback {
			t.Fatal("ordinary intent changed after expiry", err)
		}
		verified := newOutcomeCase(t, kind, Applied, Verified, Expired).view.Selection.History
		refuse(verified, outcomeInspection(verified, RollbackStarted, policy))
		restored := unverifiedExpiryFixture(t, kind, true, true).signed.next
		refuse(restored, outcomeInspection(restored, RollbackStarted, policy))
		for _, change := range []func(*Receipt){
			func(r *Receipt) { r.observed.AccessPreserved = false },
			func(r *Receipt) { r.observed.OwnershipSHA256 = policy },
			func(r *Receipt) { r.observed.StateSHA256 = policy },
			func(r *Receipt) { r.reviewOnly = true },
		} {
			bad := r
			change(&bad)
			refuse(bad, check)
		}
		for _, change := range []func(*OutcomeInspection){
			func(i *OutcomeInspection) { i.At = r.at - 1 },
			func(i *OutcomeInspection) { i.StateSHA256 = r.plan.BeforeSHA256 },
			func(i *OutcomeInspection) { i.ProcedureSHA256 = r.plan.Access.LocalExpirySHA256 },
			func(i *OutcomeInspection) { i.AccessPreserved = false },
			func(i *OutcomeInspection) { i.Access.LocalExpirySHA256 = policy },
			func(i *OutcomeInspection) { i.OwnershipSHA256 = policy },
			func(i *OutcomeInspection) { i.Scope.TargetRef = "replacement" },
			func(i *OutcomeInspection) { i.UnrelatedSHA256 = r.plan.AfterSHA256 },
		} {
			bad := check
			change(&bad)
			refuse(r, bad)
		}
		for _, change := range []func(*EffectInspection){
			func(i *EffectInspection) { i.Plan.Access.SSHSHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.ConsoleRecoverySHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.HASHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.ExclusionsSHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.LocalExpirySHA256 = policy },
			func(i *EffectInspection) { i.CurrentUnrelatedSHA256 = r.plan.PolicySHA256 },
			func(i *EffectInspection) { i.Plan.Scope.TargetRef = "replacement" },
			func(i *EffectInspection) { i.Plan.OwnershipSHA256 = policy },
			func(i *EffectInspection) { i.InspectionSHA256[1] = policy },
			func(i *EffectInspection) { interruptCustody(t, c.source) },
		} {
			calls := 0
			got, err := c.inspectIntent(func() (EffectInspection, time.Time, error) {
				i, now, err := c.measure()
				calls++
				if calls == 2 {
					change(&i)
				}
				return i, now, err
			})
			if calls != 2 {
				t.Fatal("missed final inspection")
			}
			requireNoRollbackReview(t, got, err)
		}
	}
}
