//go:build linux && amd64

package response

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

type restoreCase struct {
	*outcomeSender
	approval  RestoreApproval
	private   ed25519.PrivateKey
	signature []byte
	check     RestoreInspection
}

func restoreFixture(t *testing.T, outcome *outcomeCase) *restoreCase {
	t.Helper()
	s := senderFixture(t, outcome)
	p := s.view.Request.Trust.Expected
	pub, private := testKey(t)
	now := s.at.Unix()
	a := RestoreApproval{
		PlanSHA256: s.pins.PlanSHA256, HeadSHA256: s.pins.HeadSHA256, CapsuleSHA256: s.pins.CapsuleSHA256,
		ProcedureSHA256: p.RollbackSHA256, DestinationSHA256: fingerprint([]byte("independent destination and owner")),
		ApproverID: "restore-reviewer", ExecutorID: "restore-operator", Generation: 7,
		ApprovedAt: now - 2, MFAAt: now - 3, ExpiresAt: now + 20,
	}
	c := &restoreCase{outcomeSender: s, approval: a, private: private, check: RestoreInspection{
		OutcomePins: s.pins, Plan: p, StateSHA256: p.AfterSHA256, CurrentUnrelatedSHA256: s.pins.UnrelatedSHA256,
		Grant:      Grant{a.ApproverID, a.ExecutorID, a.Generation, pub, now - 10, now + 40, true, false},
		ExecutorID: a.ExecutorID, ObservedAt: now, ExecutorMFAAt: now - 1,
		DestinationSHA256: a.DestinationSHA256, DestinationFree: true, AccessPreserved: true,
	}}
	c.sign(t)
	return c
}

func (c *restoreCase) sign(t *testing.T) {
	t.Helper()
	message, err := c.approval.Message()
	if err != nil {
		t.Fatal(err)
	}
	c.signature = ed25519.Sign(c.private, message)
	c.check.RestoreApprovalSHA256 = fingerprint(append(message, c.signature...))
}

func (c *restoreCase) currentRestore() (RestoreInspection, time.Time, error) {
	return c.check, c.at, nil
}

func (c *restoreCase) review(current func() (RestoreInspection, time.Time, error)) (RestoreReview, error) {
	return c.verifier.ReviewQuarantineRestore(c.view.Directory, c.capsule, c.view.Basis, c.files,
		c.source, c.approval, c.signature, current)
}

func (c *restoreCase) refuseRestore(t *testing.T, current func() (RestoreInspection, time.Time, error)) {
	t.Helper()
	if got, err := c.review(current); err != ErrApproval || got != (RestoreReview{}) {
		t.Fatal("released a refused restore review", err)
	}
	r := c.view.Selection.History
	if got, err := Recover(c.view.Directory, r.plan, r.approvalHash, r.head); err != nil || got != r {
		t.Fatal("review altered the acknowledged attempt", err)
	}
}

func TestRestoreReviewRequiresIndependentApproval(t *testing.T) {
	// The original window has closed. Only the separate restore decision
	// can supply a review window after the signed quarantine observation.
	c := restoreFixture(t, newOutcomeCaseWithPlan(t, Quarantine, func(p *Plan) {
		p.ExpiresAt = p.IssuedAt + 12
	}, Applied, Verified))
	before := c.view.Selection.History
	calls := 0
	got, err := c.review(func() (RestoreInspection, time.Time, error) {
		calls++
		return c.currentRestore()
	})
	want := RestoreReview{before.at, c.approval.ApprovedAt, c.at.Unix(), c.approval.ExpiresAt}
	if err != nil || calls != 2 || got != want || got.ApprovedAt <= before.deadline {
		t.Fatal("wrong review or approval window", err)
	}
	if r, err := Recover(c.view.Directory, before.plan, before.approvalHash, before.head); err != nil || r != before {
		t.Fatal("review modified the historical quarantine", err)
	}
	for _, private := range []any{c.check, got} {
		if data, err := json.Marshal(private); err != nil || string(data) != "{}" {
			t.Fatal("review exposed private information")
		}
	}
	if data, err := json.Marshal(c.approval); !errors.Is(err, ErrProjection) || len(data) != 0 {
		t.Fatal("restore decision became an export")
	}
	for _, limit := range []string{"grant", "five minutes"} {
		t.Run(limit, func(t *testing.T) {
			b := *c
			b.approval.ExpiresAt = b.approval.ApprovedAt + 600
			until := b.check.Grant.ValidUntil
			if limit == "five minutes" {
				b.check.Grant.ValidUntil = b.approval.ExpiresAt
				until = b.approval.ApprovedAt + 300
			}
			b.sign(t)
			if got, err := b.review(b.currentRestore); err != nil || got.ApprovalUntil != until {
				t.Fatal("approval extended beyond its effective deadline", err)
			}
		})
	}
	for _, change := range []string{"original approval", "early approval", "initiator", "other head",
		"other plan", "other procedure", "other capsule", "expired", "expired grant", "disabled",
		"generation", "bad signature", "unsigned destination"} {
		t.Run(change, func(t *testing.T) {
			b := *c
			switch change {
			case "original approval":
				q := b.view.Request
				b.check.Grant = q.Grant
				b.approval.ApproverID, b.approval.ExecutorID, b.approval.Generation = q.Grant.ApproverID, q.Grant.ExecutorID, q.Grant.Generation
				b.check.ExecutorID = q.Grant.ExecutorID
				message, err := b.approval.Message()
				if err != nil {
					t.Fatal(err)
				}
				b.signature = q.ApprovalSignature
				b.check.RestoreApprovalSHA256 = fingerprint(append(message, b.signature...))
				b.refuseRestore(t, b.currentRestore)
				return
			case "early approval":
				b.approval.ApprovedAt, b.approval.MFAAt = before.at, before.at
			case "initiator":
				b.approval.ApproverID, b.check.Grant.ApproverID = before.plan.InitiatorID, before.plan.InitiatorID
			case "other head":
				b.approval.HeadSHA256 = b.pins.PlanSHA256
			case "other plan":
				b.approval.PlanSHA256 = b.pins.HeadSHA256
			case "other procedure":
				b.approval.ProcedureSHA256 = before.plan.VerificationSHA256
			case "other capsule":
				b.approval.CapsuleSHA256 = b.pins.HeadSHA256
			case "expired":
				b.approval.ExpiresAt = b.at.Unix()
			case "expired grant":
				b.check.Grant.ValidUntil = b.at.Unix()
			case "disabled":
				b.check.Grant.Enabled = false
			case "generation":
				b.check.Grant.Generation++
			}
			b.sign(t)
			if change == "bad signature" {
				b.signature[0] ^= 1
			} else if change == "unsigned destination" {
				b.approval.DestinationSHA256 = fingerprint([]byte("alternate destination"))
				b.check.DestinationSHA256 = b.approval.DestinationSHA256
				message, err := b.approval.Message()
				if err != nil {
					t.Fatal(err)
				}
				b.check.RestoreApprovalSHA256 = fingerprint(append(message, b.signature...))
			}
			b.refuseRestore(t, b.currentRestore)
		})
	}
	for _, change := range []string{"revoked", "approval pin", "key", "signature", "head", "grant", "clock", "custody"} {
		t.Run(change, func(t *testing.T) {
			b := *c
			b.signature = bytes.Clone(c.signature)
			b.check.Grant.PublicKey = bytes.Clone(c.check.Grant.PublicKey)
			calls := 0
			b.refuseRestore(t, func() (RestoreInspection, time.Time, error) {
				calls++
				if calls == 2 {
					switch change {
					case "revoked":
						b.check.Grant.Revoked = true
					case "approval pin":
						b.check.RestoreApprovalSHA256 = b.pins.ApprovalSHA256
					case "key":
						b.check.Grant.PublicKey[0] ^= 1
					case "signature":
						b.signature[0] ^= 1
					case "head":
						b.check.HeadSHA256 = b.pins.PlanSHA256
					case "grant":
						b.check.Grant.ValidUntil++
					case "clock":
						return b.check, b.at.Add(-time.Nanosecond), nil
					case "custody":
						lease, err := b.source.Custody.Acquire()
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = lease.Close() })
					}
				}
				return b.currentRestore()
			})
			if calls != 2 {
				t.Fatal("missed the final restore check")
			}
		})
	}
	for _, event := range []Event{Partial, Failed} {
		t.Run(string(event), func(t *testing.T) {
			outcome := newOutcomeCase(t, Quarantine, Applied)
			r, err := Record(outcome.view.Directory, outcome.view.Selection.History, observe(outcome.view.Selection.History, event))
			if err != nil {
				t.Fatal(err)
			}
			outcome.checkpoint(t, outcome.view.Directory, outcome.view.Request, r)
			b := restoreFixture(t, outcome)
			b.refuseRestore(t, b.currentRestore)
		})
	}
}

func TestRestoreReviewRechecksTimeAcrossSecondBoundary(t *testing.T) {
	c := restoreFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
	for _, tc := range []struct {
		name           string
		seconds        int64
		refresh, valid bool
	}{
		{"fresh", 1, true, true}, {"stale", 1, false, false}, {"expired", 20, true, false}, {"rollback", -1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got, err := c.review(func() (RestoreInspection, time.Time, error) {
				calls++
				check, at, _ := c.currentRestore()
				if calls == 2 {
					at = at.Add(time.Duration(tc.seconds) * time.Second)
					if tc.refresh {
						check.ObservedAt = at.Unix()
					}
				}
				return check, at, nil
			})
			if calls != 2 || (err == nil) != tc.valid || tc.valid && got.ReviewedAt != c.at.Unix()+tc.seconds || !tc.valid && got != (RestoreReview{}) {
				t.Fatalf("unexpected second inspection: %+v %v", got, err)
			}
		})
	}
}

func TestRestoreReviewChecksQuarantineIdentity(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		t.Run(kind, func(t *testing.T) {
			b := restoreFixture(t, newOutcomeCase(t, kind, Applied, Verified))
			b.refuseRestore(t, b.currentRestore)
		})
	}
	c := restoreFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
	if _, err := c.review(c.currentRestore); err != nil {
		t.Fatal("verified quarantine refused", err)
	}
	for name, edit := range map[string]func(*RestoreInspection){
		"replacement with identical bytes": func(i *RestoreInspection) { i.Plan.Artifact.ObjectID = "replacement" },
		"incident revision":                func(i *RestoreInspection) { i.Plan.IncidentSHA256 = i.PlanSHA256 },
		"node epoch":                       func(i *RestoreInspection) { i.Plan.Identity.Epoch = "new" },
		"owner":                            func(i *RestoreInspection) { i.Plan.Artifact.OwnerID = "new" },
		"response claim":                   func(i *RestoreInspection) { i.Plan.Scope.OwnerID = "new" },
		"metadata":                         func(i *RestoreInspection) { i.Plan.Artifact.MetadataSHA256 = i.PlanSHA256 },
		"evidence":                         func(i *RestoreInspection) { i.Plan.Artifact.EvidenceSHA256 = i.PlanSHA256 },
		"recovery reference":               func(i *RestoreInspection) { i.Plan.Artifact.RecoveryRef = "other" },
		"recovery content":                 func(i *RestoreInspection) { i.Plan.Artifact.RecoverySHA256 = i.PlanSHA256 },
		"state":                            func(i *RestoreInspection) { i.StateSHA256 = i.Plan.BeforeSHA256 },
		"access":                           func(i *RestoreInspection) { i.AccessPreserved = false },
		"unrelated policy":                 func(i *RestoreInspection) { i.CurrentUnrelatedSHA256 = i.PlanSHA256 },
		"occupied":                         func(i *RestoreInspection) { i.DestinationFree = false },
		"other destination":                func(i *RestoreInspection) { i.DestinationSHA256 = i.PlanSHA256 },
		"stale inspection":                 func(i *RestoreInspection) { i.ObservedAt-- },
		"stale MFA":                        func(i *RestoreInspection) { i.ExecutorMFAAt = i.ObservedAt - 300 },
		"executor":                         func(i *RestoreInspection) { i.ExecutorID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			for _, at := range []int{1, 2} {
				calls := 0
				c.refuseRestore(t, func() (RestoreInspection, time.Time, error) {
					calls++
					check, now, err := c.currentRestore()
					if calls == at {
						edit(&check)
						if check.Plan.Artifact.ObjectID != c.check.Plan.Artifact.ObjectID {
							check.Plan.Scope.TargetSHA256, err = check.Plan.TargetDigest()
							if err != nil {
								t.Fatal("invalid replacement fixture", err)
							}
						}
					}
					return check, now, err
				})
				if calls != at {
					t.Fatal("missed a changed inspection")
				}
			}
		})
	}
}

func TestRestoreDestinationRequiresIndependentRecord(t *testing.T) {
	c := restoreFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
	r := c.view.Selection.History
	p := r.plan
	for name, pin := range map[string]string{
		"incident": p.IncidentSHA256, "target": p.Scope.TargetSHA256,
		"owner": p.OwnershipSHA256, "baseline": p.Artifact.BaselineSHA256,
		"recovery copy": p.Artifact.RecoverySHA256, "metadata": p.Artifact.MetadataSHA256,
		"artifact evidence": p.Artifact.EvidenceSHA256, "procedure": p.RollbackSHA256,
		"verification": p.VerificationSHA256, "quarantined state": p.AfterSHA256,
		"approval": r.approvalHash, "plan": r.planHash, "head": r.head,
		"intent head": r.pins[0].previous, "application head": r.pins[1].previous,
		"application inspection": c.pins.InspectionSHA256[0], "verification inspection": c.pins.InspectionSHA256[1],
		"unrelated policy": c.pins.UnrelatedSHA256, "capsule": c.pins.CapsuleSHA256,
	} {
		t.Run(name, func(t *testing.T) {
			b := *c
			b.approval.DestinationSHA256, b.check.DestinationSHA256 = pin, pin
			b.sign(t)
			b.refuseRestore(t, b.currentRestore)
		})
	}
	if got, err := c.review(c.currentRestore); err != nil || got.QuarantineVerifiedAt != r.at {
		t.Fatal("independent destination review failed", err)
	}
}
