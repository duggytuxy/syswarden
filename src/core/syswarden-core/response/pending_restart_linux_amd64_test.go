//go:build linux && amd64

package response

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

func requireNoPendingReview(t *testing.T, got PendingReview, err error) {
	t.Helper()
	if err != ErrApproval || !reflect.DeepEqual(got, PendingReview{}) {
		t.Fatal("released a pending review after refusal", err)
	}
}

func TestPendingRestartDecisionAgreement(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			r, access := incidentReviewFixture(t, kind)
			frame, err := r.Read(func() (IncidentAccess, error) { return access, nil })
			var display IncidentFrame
			if err != nil || json.Unmarshal(frame, &display) != nil || len(display.Lines) != 9 {
				t.Fatal("missing authorized incident explanation", err)
			}
			v := offlineIncidentInput(r, access)
			prefix := receivedFixture(t, r.Capsule)
			dir := privateDir(t, r.Directory.Name())
			at := time.Unix(display.At, 0)
			r.Selection, r.Reader, r.Capsule = Selection{}, nil, nil
			offline, err := v.VerifyReceivedIncident(dir, prefix, r.Basis, func() (IncidentPins, time.Time, error) {
				return access.IncidentPins, at, nil
			})
			if err != nil || offline.History != "pending" || offline.Evidence.Complete {
				t.Fatal("missing offline prefix", err)
			}
			live := PendingInspection{IncidentPins: access.IncidentPins, Plan: r.Request.Trust.Expected,
				Inspection: r.Request.Inspection, ApprovalSHA256: access.ApprovalSHA256, HeadSHA256: access.HeadSHA256}
			live.Inspection.ObservedAt = display.At
			check := func(view IncidentReview) (PendingReview, error) {
				return ReviewPendingAfterRestart(dir, view.Request, view.Basis, func() (PendingInspection, time.Time, error) {
					return live, at, nil
				})
			}
			summary, err := check(r)
			if err != nil || !slices.Equal(summary.Explanation, display.Lines[:6]) ||
				!slices.Equal(summary.Explanation, offline.Explanation) ||
				summary.Explanation[5] != "Sources missing 1 / Contradictions 0 / Degraded true" {
				t.Fatal("pending review changed the decision or hid a source gap", err)
			}
			bad := r
			bad.Basis.RequiredNativeSources = bad.Basis.RequiredNativeSources[:1]
			got, err := check(bad)
			requireNoPendingReview(t, got, err)
			bad = r
			bad.Basis.Records = nil
			got, err = check(bad)
			requireNoPendingReview(t, got, err)
		})
	}
}

func TestPendingRestartRequiresAcknowledgedIntent(t *testing.T) {
	for _, change := range []string{"wrong approval", "wrong head", "revoked", "expired", "advanced head", "later write",
		"withdrawn", "signature", "history", "journal", "clock", "stale inspection"} {
		t.Run(change, func(t *testing.T) {
			r, live, at := pendingFixture(t, Block)
			want := r.Selection.History
			apply := func() {
				var err error
				want, err = Record(r.Directory, want, observe(want, Applied))
				if err != nil {
					t.Fatal(err)
				}
			}
			switch change {
			case "wrong approval":
				live.ApprovalSHA256 = live.HeadSHA256
			case "wrong head":
				live.HeadSHA256 = live.ApprovalSHA256
			case "revoked":
				r.Request.Grant.Revoked = true
			case "expired":
				at = time.Unix(want.deadline, 0)
				live.Inspection.ObservedAt = at.Unix()
			case "advanced head":
				apply()
				live.HeadSHA256 = want.head
			}
			r.Selection = Selection{}
			calls := 0
			check, err := ReviewPendingAfterRestart(privateDir(t, r.Directory.Name()), r.Request, r.Basis, func() (PendingInspection, time.Time, error) {
				calls++
				if calls == 2 {
					switch change {
					case "later write":
						apply()
					case "withdrawn":
						return live, at, errors.New("review withdrawn")
					case "signature":
						r.Request.ApprovalSignature[0] ^= 1
					case "history":
						replaceWithCopy(t, r.Directory, slot(want.plan))
					case "journal":
						replaceWithCopy(t, r.Basis.Directory, r.Basis.Name+".checkpoint")
					case "clock":
						at = at.Add(-time.Nanosecond)
					case "stale inspection":
						at = at.Add(time.Second)
					}
				}
				return live, at, nil
			})
			requireNoPendingReview(t, check, err)
			if got, err := Recover(r.Directory, want.plan, want.approvalHash, want.head); err != nil || got != want {
				t.Fatal("refusal changed the independently retained history", err)
			}
		})
	}
}

func TestPendingRestartPreservesTypedReview(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			r, live, at := pendingFixture(t, kind)
			original := r.Selection.History
			dir := privateDir(t, r.Directory.Name())
			r.Selection = Selection{}
			want, err := PreviewPlan(original.plan)
			if err != nil {
				t.Fatal(err)
			}
			current := func() (PendingInspection, time.Time, error) { return live, at, nil }
			got, err := ReviewPendingAfterRestart(dir, r.Request, r.Basis, current)
			if err != nil || got.Kind != kind || got.Change != want.Change || got.PreservedAccess != want.PreservedAccess ||
				got.Approval != want.Approval || got.Rollback != want.Rollback || got.ApprovalUntil != original.deadline ||
				got.EffectUntil != original.plan.EffectExpiresAt {
				t.Fatal("restart changed the signed review or extended a deadline", err)
			}
			if raw, err := json.Marshal(got); err != nil || string(raw) != "{}" {
				t.Fatal("pending review became a portable grant")
			}
			for _, change := range []string{"owner", "target", "safeguard", "inspection"} {
				t.Run(change, func(t *testing.T) {
					changed := live
					switch change {
					case "owner":
						changed.Plan.Scope.OwnerID = "another"
					case "target":
						changed.Plan.Scope.TargetRef = "other"
					case "safeguard":
						if kind == Quarantine {
							changed.Plan.Artifact.RecoveryRef = "other-copy"
						} else {
							changed.Plan.Access.ConsoleRecoverySHA256 = live.Plan.Access.HASHA256
						}
					case "inspection":
						changed.Inspection.StateSHA256 = live.Plan.AfterSHA256
					}
					target, err := changed.Plan.TargetDigest()
					if err != nil {
						t.Fatal(err)
					}
					changed.Plan.Scope.TargetSHA256 = target
					for _, when := range []int{1, 2} {
						calls := 0
						got, err := ReviewPendingAfterRestart(dir, r.Request, r.Basis, func() (PendingInspection, time.Time, error) {
							calls++
							if calls == when {
								return changed, at, nil
							}
							return current()
						})
						requireNoPendingReview(t, got, err)
						if calls != when {
							t.Fatal("missed or retried a typed inspection")
						}
					}
				})
			}
		})
	}
}

func TestPendingRestartAcrossClockBoundary(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			r, live, at := pendingFixture(t, kind)
			original := r.Selection.History
			start := time.Unix(at.Unix(), 999999999)
			for _, change := range []string{"fresh", "stale", "delay", "access", "approval", "head", "executor", "owner", "pre-effect"} {
				t.Run(change, func(t *testing.T) {
					calls := 0
					current := func() (PendingInspection, time.Time, error) {
						calls++
						if calls == 1 {
							return live, start, nil
						}
						end := start.Add(time.Nanosecond)
						if change == "delay" {
							end = start.Add(time.Second)
						}
						next := live
						next.Inspection.ObservedAt = end.Unix()
						switch change {
						case "stale":
							next.Inspection.ObservedAt--
						case "access":
							next.Inspection.AccessPreserved = false
						case "approval":
							next.ApprovalSHA256 = next.HeadSHA256
						case "head":
							next.HeadSHA256 = next.ApprovalSHA256
						case "executor":
							next.Inspection.ExecutorMFAAt--
						case "owner":
							next.Inspection.OwnershipSHA256 = next.ApprovalSHA256
						}
						return next, end, nil
					}
					if change == "pre-effect" {
						if err := RecheckPendingIncident(r.Directory, original, r.Request, r.Basis, current); err == nil {
							t.Fatal("pre-effect inspection changed")
						}
					} else {
						view, err := ReviewPendingAfterRestart(r.Directory, r.Request, r.Basis, current)
						if change == "fresh" {
							if err != nil || view.Kind != kind || view.ApprovalUntil != original.deadline || view.EffectUntil != original.plan.EffectExpiresAt {
								t.Fatal("original deadlines lost", err)
							}
						} else if err == nil || view.Kind != "" || len(view.Explanation) > 0 {
							t.Fatal("invalid inspection returned a reminder")
						}
					}
					if calls != 2 {
						t.Fatal("second inspection missing")
					}
					if got, err := Recover(r.Directory, original.plan, original.approvalHash, original.head); err != nil || got != original {
						t.Fatal("inspection advanced history", err)
					}
				})
			}
		})
	}
}
