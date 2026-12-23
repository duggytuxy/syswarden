//go:build linux && amd64

package response

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func pendingFixture(t *testing.T, kind string) (IncidentReview, PendingInspection, time.Time) {
	t.Helper()
	r, a := incidentReviewFixture(t, kind)
	current := PendingInspection{
		IncidentPins: a.IncidentPins, Plan: r.Request.Trust.Expected, Inspection: r.Request.Inspection,
		ApprovalSHA256: a.ApprovalSHA256, HeadSHA256: a.HeadSHA256,
	}
	current.Inspection.ObservedAt += 5
	return r, current, time.Unix(current.Inspection.ObservedAt, 100)
}

func TestPendingIncidentRechecksTypedTarget(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			r, current, at := pendingFixture(t, kind)
			before := r.Selection.History
			if encoded, err := json.Marshal(current); err != nil || string(encoded) != "{}" {
				t.Fatal("inspection exposed private inputs")
			}
			check := func(next PendingInspection) (int, error) {
				calls := 0
				err := RecheckPendingIncident(r.Directory, before, r.Request, r.Basis, func() (PendingInspection, time.Time, error) {
					calls++
					return next, at, nil
				})
				return calls, err
			}
			if calls, err := check(current); err != nil || calls != 2 {
				t.Fatal("fresh pending inspection failed", calls, err)
			}
			changes := map[string]func(*PendingInspection){
				"head":          func(c *PendingInspection) { c.HeadSHA256 = c.PlanSHA256 },
				"approval":      func(c *PendingInspection) { c.ApprovalSHA256 = c.HeadSHA256 },
				"incident":      func(c *PendingInspection) { c.IncidentSHA256 = c.PlanSHA256 },
				"plan":          func(c *PendingInspection) { c.PlanSHA256 = c.IncidentSHA256 },
				"inspection":    func(c *PendingInspection) { c.Inspection = r.Request.Inspection },
				"state":         func(c *PendingInspection) { c.Inspection.StateSHA256 = c.Plan.AfterSHA256 },
				"owner":         func(c *PendingInspection) { c.Inspection.OwnershipSHA256 = c.HeadSHA256 },
				"access":        func(c *PendingInspection) { c.Inspection.AccessPreserved = false },
				"preconditions": func(c *PendingInspection) { c.Inspection.PreconditionsSHA256 = c.HeadSHA256 },
				"policy":        func(c *PendingInspection) { c.Plan.PolicyGeneration++ },
				"MFA":           func(c *PendingInspection) { c.Inspection.ExecutorMFAAt = at.Unix() - 300 },
			}
			if kind == Quarantine {
				changes["replacement object"] = func(c *PendingInspection) { c.Plan.Artifact.ObjectID = "different" }
				changes["metadata"] = func(c *PendingInspection) { c.Plan.Artifact.MetadataSHA256 = c.HeadSHA256 }
				changes["recovery copy"] = func(c *PendingInspection) { c.Plan.Artifact.RecoveryRef = "other" }
			} else {
				changes["HA"] = func(c *PendingInspection) { c.Plan.Access.HASHA256 = c.HeadSHA256 }
				changes["SSH"] = func(c *PendingInspection) { c.Plan.Access.SSHSHA256 = c.HeadSHA256 }
				changes["expiry"] = func(c *PendingInspection) { c.Inspection.LocalExpiryArmed = false }
				changes["console"] = func(c *PendingInspection) { c.Plan.Access.ConsoleRecoverySHA256 = c.HeadSHA256 }
				changes["exclusions"] = func(c *PendingInspection) { c.Plan.Access.ExclusionsSHA256 = c.HeadSHA256 }
				if kind == Block {
					changes["address"] = func(c *PendingInspection) { c.Plan.Address = "192.0.2.9" }
				}
			}
			for name, change := range changes {
				t.Run(name, func(t *testing.T) {
					next := current
					change(&next)
					// Even a self-consistent replacement cannot take the
					// original target's place in a pending transaction.
					target, err := next.Plan.TargetDigest()
					if err != nil {
						t.Fatal(err)
					}
					next.Plan.Scope.TargetSHA256 = target
					if calls, err := check(next); calls != 1 || err != ErrApproval {
						t.Fatal("changed input reached a second inspection", calls, err)
					}
				})
			}
			if got, err := Recover(r.Directory, before.plan, before.approvalHash, before.head); err != nil || got != before {
				t.Fatal("inspection changed the pending transaction", err)
			}
		})
	}
}

func TestPendingIncidentRequiresCurrentHead(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		for _, change := range []string{"revoked", "replaced segment", "replaced checkpoint", "replaced history", "advanced history", "target", "clock", "inspection expired", "reused input"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				r, live, at := pendingFixture(t, kind)
				pending := r.Selection.History
				expected := pending
				calls := 0
				err := RecheckPendingIncident(r.Directory, pending, r.Request, r.Basis, func() (PendingInspection, time.Time, error) {
					calls++
					if calls == 2 {
						switch change {
						case "revoked":
							return live, at, errors.New("withdrawn")
						case "replaced segment":
							replaceWithCopy(t, r.Basis.Directory, r.Basis.Name)
						case "replaced checkpoint":
							replaceWithCopy(t, r.Basis.Directory, r.Basis.Name+".checkpoint")
						case "replaced history":
							replaceWithCopy(t, r.Directory, slot(pending.plan))
						case "advanced history":
							var err error
							expected, err = Record(r.Directory, pending, observe(pending, Applied))
							if err != nil {
								t.Fatal(err)
							}
						case "target":
							live.Plan.Scope.TargetRef = "replacement"
						case "clock":
							at = at.Add(-time.Nanosecond)
						case "inspection expired":
							at = at.Add(time.Second)
						case "reused input":
							r.Request.ApprovalSignature[0] ^= 1
						}
					}
					return live, at, nil
				})
				if calls != 2 || err != ErrApproval {
					t.Fatal("stale pending inspection succeeded", calls, err)
				}
				if got, err := Recover(r.Directory, expected.plan, expected.approvalHash, expected.head); err != nil || got != expected {
					t.Fatal("inspection changed the history", err)
				}
			})
		}
	}
}

func TestPendingIncidentRejectsHistoricalOrUnboundAttempt(t *testing.T) {
	r, live, at := pendingFixture(t, Block)
	pending := r.Selection.History
	deny := func(name string, v IncidentReview, receipt Receipt, now time.Time) {
		t.Helper()
		if err := RecheckPendingIncident(v.Directory, receipt, v.Request, v.Basis, func() (PendingInspection, time.Time, error) {
			check := live
			check.Inspection.ObservedAt = now.Unix()
			return check, now, nil
		}); err != ErrApproval {
			t.Fatal("accepted", name, err)
		}
	}
	deny("before intent", r, pending, time.Unix(pending.intentAt-1, 0))
	deny("at deadline", r, pending, time.Unix(pending.deadline, 0))
	other := r
	other.Request.Inspection.ObservedAt++
	deny("different original inspection", other, pending, at)
	other = r
	other.Basis.RequiredNativeSources = other.Basis.RequiredNativeSources[:1]
	deny("omitted missing source", other, pending, at)
	review, err := RecoverReviewed(r.Directory, r.Request, live.ApprovalSHA256, live.HeadSHA256, at.Unix())
	if err != nil {
		t.Fatal(err)
	}
	deny("review receipt", r, review, at)
	applied, err := Record(r.Directory, pending, observe(pending, Applied))
	if err != nil {
		t.Fatal(err)
	}
	deny("log already advanced", r, pending, at)
	deny("applied receipt", r, applied, at)
}
