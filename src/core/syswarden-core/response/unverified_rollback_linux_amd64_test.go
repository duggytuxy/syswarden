//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func unverifiedRollbackFixture(t *testing.T, kind string, events ...Event) *unverifiedAppendCase {
	t.Helper()
	c := applicationHistory(t, kind, events...)
	r := c.view.Selection.History
	check := outcomeInspection(r, RollbackStarted, c.pins.UnrelatedSHA256)
	// Review can cross the network deadline within one trust interval.
	check.At = r.plan.EffectExpiresAt - 30
	o, raw, err := r.PrepareUnverifiedRollbackIntent(c.pins.UnrelatedSHA256, check)
	if err != nil || len(raw) == 0 || fingerprint(raw) != o.EvidenceSHA256 {
		t.Fatal("lost the private rollback intent inspection", err)
	}
	return signedInspectionAppend(t, c, o, raw)
}

func (c *unverifiedAppendCase) inspectIntent(current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	return c.reviewer.ReviewUnverifiedRollbackIntent(c.view.Directory, c.prefix, c.capsule, c.view.Basis, c.files, c.source, current)
}

func TestUnverifiedRollbackIntentAfterReceiptLoss(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, events := range [][]Event{{Applied}, {Partial}, {Applied, Partial}} {
			c := unverifiedRollbackFixture(t, kind, events...)
			next := c.signed.next
			for state, digest := range map[string]string{"original_state": next.plan.BeforeSHA256, "effect_present": next.plan.AfterSHA256} {
				calls := 0
				report, err := c.inspectIntent(func() (EffectInspection, time.Time, error) {
					check, now, err := c.measure()
					calls++
					if calls == 2 {
						now = time.Unix(next.plan.EffectExpiresAt, 0)
					}
					check.StateSHA256, check.ObservedAt = digest, now.Unix()
					return check, now, err
				})
				if err != nil || calls != 2 || report.History != "partial" || report.Kind != kind ||
					!slices.Equal(report.Timeline, c.timeline) || report.ObservedState != state ||
					report.ObservedAt != report.EffectUntil || !report.Evidence.EffectExpired ||
					!report.Evidence.Authentic || report.Evidence.Complete || report.ExpiryInspectionState != "" ||
					report.Evidence.Observation != capsule.Redacted || report.Evidence.RollbackResult != capsule.Missing {
					t.Fatal("lost the application chronology or promoted a rollback intent", kind, events, err)
				}
				if raw, err := json.Marshal(report); err != nil || string(raw) != "{}" {
					t.Fatal("private measurement became an export")
				}
			}
			// A partial application and a pending rollback can both read
			// "partial". Only the latter has a missing rollback result.
			report, err := c.rollbackReview(c.measure)
			requireNoRollbackReview(t, report, err)
			report, err = c.compare(c.measure)
			requireNoRollbackReview(t, report, err)
			c.refuse(t, c.authorize)
			if got, err := Recover(c.view.Directory, next.plan, next.approvalHash, next.head); err != nil || got != next {
				t.Fatal("review changed the protected history", err)
			}
		}
	}
}

func TestUnverifiedRollbackIntentRequiresOwnedEffect(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		c := applicationHistory(t, kind, Applied, Partial)
		r, policy := c.view.Selection.History, c.pins.UnrelatedSHA256
		check := outcomeInspection(r, RollbackStarted, policy)
		refuse := func(r Receipt, check OutcomeInspection) {
			t.Helper()
			if got, raw, err := r.PrepareUnverifiedRollbackIntent(policy, check); err != ErrTransition || got != (Observation{}) || raw != nil {
				t.Fatal("invalid inspection produced a private record", err)
			}
		}
		if kind == Quarantine {
			refuse(r, check)
			continue
		}
		if _, _, err := r.PrepareOutcome(policy, check); err != ErrTransition {
			t.Fatal("partial result substituted for verification")
		}
		for _, change := range []func(*Receipt){
			func(r *Receipt) { r.observed.StateSHA256 = r.plan.BeforeSHA256 },
			func(r *Receipt) { r.observed.AccessPreserved = false },
			func(r *Receipt) { r.observed.OwnershipSHA256 = policy },
			func(r *Receipt) { r.reviewOnly = true },
		} {
			bad := r
			change(&bad)
			refuse(bad, check)
		}
		for _, change := range []func(*OutcomeInspection){
			func(i *OutcomeInspection) { i.Event = Applied },
			func(i *OutcomeInspection) { i.StateSHA256 = r.plan.BeforeSHA256 },
			func(i *OutcomeInspection) { i.ProcedureSHA256 = r.plan.VerificationSHA256 },
			func(i *OutcomeInspection) { i.Scope.TargetRef = "other" },
			func(i *OutcomeInspection) { i.OwnershipSHA256 = policy },
			func(i *OutcomeInspection) { i.Access.LocalExpirySHA256 = policy },
			func(i *OutcomeInspection) { i.AccessPreserved = false },
			func(i *OutcomeInspection) { i.UnrelatedSHA256 = r.plan.AfterSHA256 },
		} {
			bad := check
			change(&bad)
			refuse(r, bad)
		}
		for _, prior := range []Receipt{newOutcomeCase(t, kind).view.Selection.History,
			newOutcomeCase(t, kind, Applied, Verified).view.Selection.History,
			applicationHistory(t, kind, Failed).view.Selection.History} {
			refuse(prior, outcomeInspection(prior, RollbackStarted, policy))
		}
		fixture := unverifiedRollbackFixture(t, kind, Partial)
		for _, change := range []func(*EffectInspection){
			func(i *EffectInspection) { i.Plan.Access.SSHSHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.ConsoleRecoverySHA256 = policy },
			func(i *EffectInspection) { i.Plan.Access.HASHA256 = policy },
			func(i *EffectInspection) { i.CurrentUnrelatedSHA256 = i.Plan.PolicySHA256 },
			func(i *EffectInspection) { i.Plan.Scope.TargetRef = "other" },
			func(i *EffectInspection) { i.Plan.RollbackSHA256 = policy },
			func(i *EffectInspection) { i.ObservedAt-- },
		} {
			calls := 0
			report, err := fixture.inspectIntent(func() (EffectInspection, time.Time, error) {
				i, now, err := fixture.measure()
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

func TestUnverifiedRollbackIntentBindsSignedPartialHistory(t *testing.T) {
	for _, change := range []string{"prefix commitments", "intent commitments", "late prefix", "same head",
		"missing intent", "reordered", "repinned intent", "extra result", "lost custody", "changed pin"} {
		t.Run(change, func(t *testing.T) {
			c := unverifiedRollbackFixture(t, Isolate, Applied, Partial)
			next := c.signed.next
			switch change {
			case "prefix commitments", "late prefix":
				at := c.prior.at
				if change == "late prefix" {
					at = next.at + 1
				}
				raw := c.signed.sign(t, c.prior, at, change == "late prefix")
				c.prefix, c.reviewer.CapsuleSHA256 = receivedFixture(t, raw), fingerprint(raw)
			case "intent commitments":
				raw := c.signed.sign(t, next, next.at, false)
				c.capsule, c.pins.CapsuleSHA256 = receivedFixture(t, raw), fingerprint(raw)
			case "same head":
				c.pins.HeadSHA256 = c.prior.head
			case "missing intent":
				c.files = c.files[:2]
				c.pins.InspectionSHA256[2] = ""
			case "reordered":
				c.files[0], c.files[1] = c.files[1], c.files[0]
				pins := &c.pins.InspectionSHA256
				pins[0], pins[1] = pins[1], pins[0]
			case "repinned intent":
				data, _, ok := readPrivateEvidence(c.files[2], maxOutcomeBytes)
				other := bytes.ReplaceAll(data, []byte(next.plan.RollbackSHA256), []byte(next.plan.VerificationSHA256))
				if !ok || bytes.Equal(data, other) {
					t.Fatal("missing intent fixture")
				}
				c.files[2], c.pins.InspectionSHA256[2] = receivedFixture(t, other), fingerprint(other)
			case "extra result":
				if _, err := Record(c.view.Directory, next, observe(next, RolledBack)); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			report, err := c.inspectIntent(func() (EffectInspection, time.Time, error) {
				i, now, err := c.measure()
				calls++
				if calls == 2 {
					switch change {
					case "lost custody":
						interruptCustody(t, c.source)
					case "changed pin":
						i.CapsuleSHA256 = c.reviewer.CapsuleSHA256
					}
				}
				return i, now, err
			})
			requireNoRollbackReview(t, report, err)
			if (change == "lost custody" || change == "changed pin") && calls != 2 {
				t.Fatal("missed final custody lookup")
			}
		})
	}
}
