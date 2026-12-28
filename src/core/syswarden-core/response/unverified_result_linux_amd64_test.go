//go:build linux && amd64

package response

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func disputedResult(t *testing.T, c *outcomeCase, late bool) *unverifiedAppendCase {
	t.Helper()
	r, policy := c.view.Selection.History, c.pins.UnrelatedSHA256
	check := outcomeInspection(r, RolledBack, policy)
	if late {
		check.At = r.plan.EffectExpiresAt
	}
	o, data, err := r.PrepareOutcome(policy, check)
	if err != nil || len(data) == 0 || fingerprint(data) != o.EvidenceSHA256 {
		t.Fatal("missing private rollback result", err)
	}
	return signedInspectionAppend(t, c, o, data)
}

func unverifiedResultFixture(t *testing.T, kind string, late bool, events ...Event) *unverifiedAppendCase {
	t.Helper()
	intent := unverifiedRollbackFixture(t, kind, events...)
	c := intent.outcomeCase
	c.checkpoint(t, c.view.Directory, c.view.Request, intent.signed.next)
	return disputedResult(t, c, late)
}

func (c *unverifiedAppendCase) inspectResult(current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	return c.reviewer.ReviewUnverifiedRollbackResult(c.view.Directory, c.prefix, c.capsule, c.view.Basis, c.files, c.source, current)
}

func TestUnverifiedRollbackResultAfterReceiptLoss(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, events := range [][]Event{{Applied}, {Partial}, {Applied, Partial}} {
			for _, late := range []bool{false, true} {
				c := unverifiedResultFixture(t, kind, late, events...)
				next := c.signed.next
				for state, digest := range map[string]string{"original_state": next.plan.BeforeSHA256, "effect_present": next.plan.AfterSHA256} {
					calls := 0
					got, err := c.inspectResult(func() (EffectInspection, time.Time, error) {
						i, now, err := c.measure()
						now = now.Add(time.Duration(calls) * time.Second)
						calls++
						i.ObservedAt, i.StateSHA256 = now.Unix(), digest
						return i, now, err
					})
					if err != nil || calls != 2 || got.History != "rolled_back" || got.Kind != kind ||
						!slices.Equal(got.Timeline, c.timeline) || got.ObservedState != state ||
						got.ObservedAt != c.at.Unix()+1 || got.EffectUntil != next.plan.EffectExpiresAt ||
						got.Evidence.EffectExpired != late || got.Evidence.Complete || !got.Evidence.Authentic ||
						got.Evidence.Observation != capsule.Redacted || got.Evidence.RollbackResult != capsule.Redacted {
						t.Fatal("lost restoration timing or promoted the original application", kind, events, late, err)
					}
					if data, err := json.Marshal(got); err != nil || string(data) != "{}" {
						t.Fatal("private measurement escaped review", err)
					}
					if local, err := c.verifier.VerifyReceived(c.view.Directory, c.capsule, got.ObservedAt); err != nil || local != got.Evidence {
						t.Fatal("independent successor assessment disagreed", err)
					}
				}
				report, err := c.inspectFailure(c.measure)
				requireNoRollbackReview(t, report, err)
				full, err := c.verifier.VerifyReceivedOutcome(c.view.Directory, c.capsule, c.view.Basis, c.files, c.current)
				requireNoOutcome(t, full, err)
				c.refuse(t, c.authorize)
				if got, err := Recover(c.view.Directory, next.plan, next.approvalHash, next.head); err != nil || got != next {
					t.Fatal("review changed the signed history", err)
				}
			}
		}
	}
	for _, change := range []string{"verified", "intent", "failure", "missing prefix", "same head", "reordered", "late prefix", "changed pin", "lost custody"} {
		t.Run(change, func(t *testing.T) {
			var c *unverifiedAppendCase
			switch change {
			case "verified":
				c = disputedResult(t, newOutcomeCase(t, Isolate, Applied, Verified, RollbackStarted), false)
			case "intent":
				c = unverifiedRollbackFixture(t, Isolate, Applied, Partial)
			case "failure":
				c = unverifiedFailureFixture(t, Isolate, Applied, Partial)
			default:
				c = unverifiedResultFixture(t, Isolate, false, Applied, Partial)
			}
			switch change {
			case "missing prefix":
				c.prefix = nil
			case "same head":
				c.pins.HeadSHA256 = c.prior.head
			case "reordered":
				c.files[2], c.files[3] = c.files[3], c.files[2]
				pins := &c.pins.InspectionSHA256
				pins[2], pins[3] = pins[3], pins[2]
			case "late prefix":
				raw := c.signed.sign(t, c.prior, c.signed.next.at+1, true)
				c.prefix, c.reviewer.CapsuleSHA256 = receivedFixture(t, raw), fingerprint(raw)
			}
			calls := 0
			got, err := c.inspectResult(func() (EffectInspection, time.Time, error) {
				i, now, err := c.measure()
				calls++
				if calls == 2 {
					switch change {
					case "changed pin":
						i.InspectionSHA256[3] = i.InspectionSHA256[2]
					case "lost custody":
						interruptCustody(t, c.source)
					}
				}
				return i, now, err
			})
			requireNoRollbackReview(t, got, err)
			if (change == "changed pin" || change == "lost custody") && calls != 2 {
				t.Fatal("missed final custody lookup")
			}
		})
	}
}

func TestRollbackResultRequiresOwnedPlaybook(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		c := unverifiedResultFixture(t, kind, false, Partial)
		r, policy := c.prior, c.pins.UnrelatedSHA256
		result := outcomeInspection(r, RolledBack, policy)
		refuse := func(history Receipt, check OutcomeInspection) {
			t.Helper()
			if got, raw, err := history.PrepareOutcome(policy, check); err != ErrTransition || got != (Observation{}) || raw != nil {
				t.Fatal("ambiguous restoration produced a private record", err)
			}
		}
		for _, change := range []func(*Observation){
			func(o *Observation) { o.StateSHA256 = r.plan.BeforeSHA256 },
			func(o *Observation) { o.OwnershipSHA256 = policy },
			func(o *Observation) { o.AccessPreserved = false },
		} {
			bad := r
			change(&bad.rollback)
			refuse(bad, result)
			for _, event := range []Event{Partial, Expired} {
				dir := privateDir(t, "")
				initial := beginFixture(t, dir, kind)
				uncertain := observe(initial, event)
				change(&uncertain)
				prior, err := Record(dir, initial, uncertain)
				if err != nil {
					t.Fatal(err)
				}
				if event == Expired {
					refuse(prior, outcomeInspection(prior, RollbackStarted, policy))
				}
				intent, err := Record(dir, prior, observe(prior, RollbackStarted))
				if err != nil {
					t.Fatal(err)
				}
				refuse(intent, outcomeInspection(intent, RolledBack, policy))
				if got, err := Record(dir, intent, observe(intent, RolledBack)); err != nil || got.State() != "rolled_back" {
					t.Fatal("ordinary history was lost", err)
				}
			}
		}
		for _, change := range []func(*EffectInspection){
			func(i *EffectInspection) { i.Plan.OwnershipSHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.SSHSHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.ConsoleRecoverySHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.HASHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.LocalExpirySHA256 = policy },
			func(i *EffectInspection) { i.CurrentUnrelatedSHA256 = i.Plan.PolicySHA256 },
			func(i *EffectInspection) { i.IncidentSHA256 = policy },
			func(i *EffectInspection) { i.ObservedAt-- },
			func(i *EffectInspection) { i.StateSHA256 = i.Plan.BeforeSHA256 },
			func(i *EffectInspection) {
				i.Plan.Scope.TargetRef = "replacement"
				digest, err := i.Plan.TargetDigest()
				if err != nil || digest == i.Plan.Scope.TargetSHA256 {
					t.Fatal("invalid substitute target", err)
				}
				i.Plan.Scope.TargetSHA256 = digest
			},
		} {
			calls := 0
			report, err := c.inspectResult(func() (EffectInspection, time.Time, error) {
				i, now, err := c.measure()
				calls++
				if calls == 2 {
					change(&i)
				}
				return i, now, err
			})
			if calls != 2 {
				t.Fatal("missed final measurement")
			}
			requireNoRollbackReview(t, report, err)
		}
	}
}
