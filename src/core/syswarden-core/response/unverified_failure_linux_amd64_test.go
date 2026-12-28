//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func disputedFailure(t *testing.T, c *outcomeCase) *unverifiedAppendCase {
	t.Helper()
	r, policy := c.view.Selection.History, c.pins.UnrelatedSHA256
	check := outcomeInspection(r, Failed, policy)
	check.ProcedureSHA256 = r.plan.RollbackSHA256
	o, raw, err := r.PrepareRollbackFailure(policy, check)
	if err != nil || len(raw) == 0 || fingerprint(raw) != o.EvidenceSHA256 {
		t.Fatal("missing private rollback failure inspection", err)
	}
	return signedInspectionAppend(t, c, o, raw)
}

func unverifiedFailureFixture(t *testing.T, kind string, events ...Event) *unverifiedAppendCase {
	t.Helper()
	intent := unverifiedRollbackFixture(t, kind, events...)
	c := intent.outcomeCase
	// Establish the acknowledged intent independently before losing
	// the receipt for the subsequent failure.
	c.checkpoint(t, c.view.Directory, c.view.Request, intent.signed.next)
	return disputedFailure(t, c)
}

func (c *unverifiedAppendCase) inspectFailure(current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	return c.reviewer.ReviewUnverifiedRollbackFailure(c.view.Directory, c.prefix, c.capsule, c.view.Basis, c.files, c.source, current)
}

func TestUnverifiedRollbackFailureAfterReceiptLoss(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, events := range [][]Event{{Applied}, {Partial}, {Applied, Partial}} {
			c := unverifiedFailureFixture(t, kind, events...)
			next := c.signed.next
			for state, digest := range map[string]string{"original_state": next.plan.BeforeSHA256, "effect_present": next.plan.AfterSHA256} {
				calls := 0
				report, err := c.inspectFailure(func() (EffectInspection, time.Time, error) {
					check, now, err := c.measure()
					calls++
					if calls == 2 {
						now = time.Unix(next.plan.EffectExpiresAt, 0)
					}
					check.StateSHA256, check.ObservedAt = digest, now.Unix()
					return check, now, err
				})
				if err != nil || calls != 2 || report.History != "failed" || report.Kind != kind ||
					!slices.Equal(report.Timeline, c.timeline) || report.ObservedState != state ||
					report.ObservedAt != report.EffectUntil || !report.Evidence.EffectExpired ||
					!report.Evidence.Authentic || report.Evidence.Complete || report.ExpiryInspectionState != "" ||
					report.Evidence.Observation != capsule.Redacted || report.Evidence.RollbackResult != capsule.Missing {
					t.Fatal("lost the signed failure or inferred recovery", kind, events, err)
				}
				if raw, err := json.Marshal(report); err != nil || string(raw) != "{}" {
					t.Fatal("private inspection became an export")
				}
				local, err := c.verifier.VerifyReceived(c.view.Directory, c.capsule, report.ObservedAt)
				if err != nil || local != report.Evidence {
					t.Fatal("independent successor assessment disagreed", err)
				}
			}
			report, err := c.rollbackReview(c.measure)
			requireNoRollbackReview(t, report, err)
			report, err = c.inspectIntent(c.measure)
			requireNoRollbackReview(t, report, err)
			c.refuse(t, c.authorize)
			if got, err := Recover(c.view.Directory, next.plan, next.approvalHash, next.head); err != nil || got != next {
				t.Fatal("review changed the protected history", err)
			}
		}
	}
}

// A later observation may reestablish the owned effect. It cannot retroactively
// prove that the earlier application or intent had preserved access and policy.
func TestRollbackFailureRequiresOwnedHistory(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		c := unverifiedFailureFixture(t, kind, Applied, Partial)
		r, policy := c.prior, c.pins.UnrelatedSHA256
		check := outcomeInspection(r, Failed, policy)
		check.ProcedureSHA256 = r.plan.RollbackSHA256
		refuse := func(history Receipt, inspection OutcomeInspection) {
			t.Helper()
			if got, raw, err := history.PrepareRollbackFailure(policy, inspection); err != ErrTransition || got != (Observation{}) || raw != nil {
				t.Fatal("ambiguous failure acquired a private record", err)
			}
		}
		for _, change := range []func(*Observation){
			func(o *Observation) { o.StateSHA256 = r.plan.BeforeSHA256 },
			func(o *Observation) { o.OwnershipSHA256 = policy },
			func(o *Observation) { o.AccessPreserved = false },
		} {
			bad := r
			change(&bad.rollback)
			refuse(bad, check)

			// Ordinary recording retains an incomplete earlier measurement.
			// A later valid intent must not make it eligible for this review.
			dir := privateDir(t, "")
			initial := beginFixture(t, dir, kind)
			partial := observe(initial, Partial)
			change(&partial)
			previous, err := Record(dir, initial, partial)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := Record(dir, previous, observe(previous, RollbackStarted))
			if err != nil {
				t.Fatal(err)
			}
			failed := outcomeInspection(intent, Failed, policy)
			failed.ProcedureSHA256 = intent.plan.RollbackSHA256
			refuse(intent, failed)
			if got, err := Record(dir, intent, observe(intent, Failed)); err != nil || got.State() != "failed" {
				t.Fatal("ordinary failure recording was lost", err)
			}
		}
		for _, change := range []func(*OutcomeInspection){
			func(i *OutcomeInspection) { i.Event = RolledBack },
			func(i *OutcomeInspection) { i.At = r.at - 1 },
			func(i *OutcomeInspection) { i.PlanSHA256 = policy },
			func(i *OutcomeInspection) { i.StateSHA256 = r.plan.BeforeSHA256 },
			func(i *OutcomeInspection) { i.ProcedureSHA256 = r.plan.VerificationSHA256 },
			func(i *OutcomeInspection) { i.OwnershipSHA256 = policy },
			func(i *OutcomeInspection) { i.Access.ExclusionsSHA256 = policy },
			func(i *OutcomeInspection) { i.Scope.TargetRef = "other" },
			func(i *OutcomeInspection) { i.UnrelatedSHA256 = r.plan.AfterSHA256 },
		} {
			bad := check
			change(&bad)
			refuse(r, bad)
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
			report, err := c.inspectFailure(func() (EffectInspection, time.Time, error) {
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

func TestUnverifiedRollbackFailureRequiresSignedIntent(t *testing.T) {
	for _, change := range []string{"verified", "intent only", "missing prefix", "same head", "late prefix", "absent failure", "torn failure",
		"prefix commitments", "failure commitments", "missing intent", "reordered", "repinned failure", "changed pin", "lost custody"} {
		t.Run(change, func(t *testing.T) {
			var c *unverifiedAppendCase
			switch change {
			case "verified":
				c = disputedFailure(t, newOutcomeCase(t, Isolate, Applied, Verified, RollbackStarted))
			case "intent only":
				c = unverifiedRollbackFixture(t, Isolate, Applied, Partial)
			default:
				c = unverifiedFailureFixture(t, Isolate, Applied, Partial)
			}
			next := c.signed.next
			switch change {
			case "missing prefix":
				c.prefix = nil
			case "same head":
				c.pins.HeadSHA256 = c.prior.head
			case "absent failure", "torn failure":
				dir, err := os.OpenRoot(c.view.Directory.Name())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = dir.Close() }()
				raw, err := dir.ReadFile(slot(next.plan))
				if err != nil || len(raw) == 0 {
					t.Fatal("missing history", err)
				}
				end := len(raw) - 1
				if change == "absent failure" {
					end = bytes.LastIndexByte(raw[:end], '\n') + 1
				}
				if end == 0 || dir.WriteFile(slot(next.plan), raw[:end], 0600) != nil {
					t.Fatal("failed to create an incomplete history")
				}
				if change == "absent failure" {
					if got, err := Recover(c.view.Directory, next.plan, next.approvalHash, c.prior.head); err != nil || got != c.prior {
						t.Fatal("missing exact rollback intent", err)
					}
				}
			case "prefix commitments", "late prefix":
				at := c.prior.at
				if change == "late prefix" {
					at = next.at + 1
				}
				raw := c.signed.sign(t, c.prior, at, change == "late prefix")
				c.prefix, c.reviewer.CapsuleSHA256 = receivedFixture(t, raw), fingerprint(raw)
			case "failure commitments":
				raw := c.signed.sign(t, next, next.at, false)
				c.capsule, c.pins.CapsuleSHA256 = receivedFixture(t, raw), fingerprint(raw)
			case "missing intent":
				c.files = append(c.files[:2], c.files[3])
				pins := &c.pins.InspectionSHA256
				pins[2], pins[3] = pins[3], ""
			case "reordered":
				c.files[2], c.files[3] = c.files[3], c.files[2]
				pins := &c.pins.InspectionSHA256
				pins[2], pins[3] = pins[3], pins[2]
			case "repinned failure":
				data, _, ok := readPrivateEvidence(c.files[3], maxOutcomeBytes)
				other := bytes.ReplaceAll(data, []byte(next.plan.RollbackSHA256), []byte(next.plan.VerificationSHA256))
				if !ok || bytes.Equal(data, other) {
					t.Fatal("missing failure fixture")
				}
				c.files[3], c.pins.InspectionSHA256[3] = receivedFixture(t, other), fingerprint(other)
			}
			calls := 0
			report, err := c.inspectFailure(func() (EffectInspection, time.Time, error) {
				i, now, err := c.measure()
				calls++
				if calls == 2 {
					switch change {
					case "lost custody":
						interruptCustody(t, c.source)
					case "changed pin":
						i.InspectionSHA256[3] = i.InspectionSHA256[2]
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

func TestResponseRedactionRejectsInvalidSource(t *testing.T) {
	r := newOutcomeCase(t, Isolate, Applied, Verified, RollbackStarted, RolledBack).view.Selection.History
	for _, change := range []func(*Receipt){
		func(r *Receipt) { r.observed.StateSHA256 = "" },
		func(r *Receipt) { r.observed.EvidenceSHA256 = r.planHash },
		func(r *Receipt) { r.rollback.EvidenceSHA256 = r.observed.EvidenceSHA256 },
		func(r *Receipt) { r.rollback.StateSHA256 = r.plan.AfterSHA256 },
	} {
		bad := r
		change(&bad)
		for _, redact := range []bool{false, true} {
			if got, err := bad.Evidence(redact); err != capsule.ErrEvidence || got != (capsule.Evidence{}) {
				t.Fatal("private and redacted projections disagree on invalid evidence", err)
			}
		}
	}
}
