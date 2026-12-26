//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
	"syswarden-core/journal"
	"syswarden-core/observation"
)

func unresolvedCase(t *testing.T, kind string, expired, failed bool) *outcomeSender {
	t.Helper()
	events := []Event{Applied, Verified}
	if expired {
		events = append(events, Expired)
	}
	c := newOutcomeCase(t, kind, append(events, RollbackStarted)...)
	if failed {
		r := c.view.Selection.History
		check := outcomeInspection(r, Failed, c.pins.UnrelatedSHA256)
		check.ProcedureSHA256 = r.plan.RollbackSHA256
		o, raw, err := r.PrepareRollbackFailure(c.pins.UnrelatedSHA256, check)
		if err != nil || len(raw) == 0 || fingerprint(raw) != o.EvidenceSHA256 {
			t.Fatal("failure inspection lost", err)
		}
		c.pins.InspectionSHA256[len(c.files)] = o.EvidenceSHA256
		c.files = append(c.files, receivedFixture(t, raw))
		c.timeline = append(c.timeline, OutcomeStep{Event: Failed, At: check.At})
		next, err := Record(c.view.Directory, r, o)
		if err != nil {
			t.Fatal(err)
		}
		c.checkpoint(t, c.view.Directory, c.view.Request, next)
	}
	return senderFixture(t, c)
}

func (s *outcomeSender) rollbackInspection() RollbackInspection {
	p := s.view.Request.Trust.Expected
	return RollbackInspection{
		OutcomePins: s.pins, Plan: p, ObservedAt: s.at.Unix(), StateSHA256: p.AfterSHA256,
		AccessPreserved: true, CurrentUnrelatedSHA256: s.pins.UnrelatedSHA256,
	}
}

func (s *outcomeSender) rollbackReview(current func() (RollbackInspection, time.Time, error)) (RollbackReview, error) {
	return s.verifier.ReviewUnresolvedRollback(s.view.Directory, s.capsule, s.view.Basis, s.files, s.source, current)
}

func (s *outcomeSender) rollbackDisplay() ([]byte, error) {
	return s.view.ReadUnresolvedRollback(s.source, s.files, func() (IncidentAccess, OutcomePins, error) {
		return s.access, s.pins, nil
	})
}

func requireNoRollbackReview(t *testing.T, result RollbackReview, err error) {
	t.Helper()
	if err != ErrProjection || !reflect.DeepEqual(result, RollbackReview{}) {
		t.Fatal("refusal exposed rollback evidence", err)
	}
}

func TestUnresolvedRollbackPreservesSignedHistoryAfterRestart(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, expired := range []bool{false, true} {
			for _, failed := range []bool{false, true} {
				s := unresolvedCase(t, kind, expired, failed)
				r := s.view.Selection.History
				want, err := s.view.Read(func() (IncidentAccess, error) { return s.access, nil })
				if err != nil {
					t.Fatal(err)
				}
				s.view.Directory = privateDir(t, s.view.Directory.Name())
				s.view.Selection.History = Receipt{}
				raw, err := s.rollbackDisplay()
				var frame IncidentFrame
				history := "partial"
				if failed {
					history = "failed"
				}
				if err != nil || !bytes.Equal(raw, want) || json.Unmarshal(raw, &frame) != nil || len(frame.Lines) != 9 ||
					frame.Lines[5] != "Sources missing 1 / Contradictions 0 / Degraded true" ||
					frame.Lines[7] != "History "+history+" / Observation redacted / Rollback missing" {
					t.Fatal("lost the signed historical explanation", err)
				}
				for _, state := range []string{"original_state", "effect_present"} {
					inspect := s.rollbackInspection()
					if state == "original_state" {
						inspect.StateSHA256 = r.plan.BeforeSHA256
					}
					lookups := 0
					got, err := s.rollbackReview(func() (RollbackInspection, time.Time, error) {
						now := s.at.Add(time.Duration(lookups) * time.Second)
						inspect.ObservedAt = now.Unix()
						lookups++
						return inspect, now, nil
					})
					if err != nil || lookups != 2 || got.History != history || got.Kind != kind || !got.Coverage.Missing ||
						got.ObservedAt != s.at.Unix()+1 || got.ObservedState != state || got.EffectUntil != r.plan.EffectExpiresAt ||
						!slices.Equal(got.Timeline, s.timeline) || !slices.Equal(got.Explanation, frame.Lines[:6]) ||
						!got.Evidence.Authentic || got.Evidence.Complete || got.Evidence.EffectExpired != expired ||
						got.Evidence.Observation != capsule.Redacted || got.Evidence.RollbackResult != capsule.Missing {
						t.Fatal("a fresh measurement changed rollback history", kind, history, state, err)
					}
					for _, private := range []any{got, inspect} {
						if data, err := json.Marshal(private); err != nil || string(data) != "{}" {
							t.Fatal("private inspection became an export")
						}
					}
				}
				s.refuse(t, s.authorize)
				outcome, err := s.verifier.VerifyReceivedOutcome(s.view.Directory, s.capsule, s.view.Basis, s.files, s.current)
				requireNoOutcome(t, outcome, err)
				if recovered, err := Recover(s.view.Directory, r.plan, r.approvalHash, r.head); err != nil || recovered != r {
					t.Fatal("comparison changed the protected history", err)
				}
			}
		}
	}
}

func TestUnresolvedRollbackAcrossExpiry(t *testing.T) {
	c := newOutcomeCaseWithPlan(t, Block, func(p *Plan) {
		p.ExpiresAt = p.IssuedAt + 40
		p.EffectExpiresAt = p.ExpiresAt
	}, Applied, Verified, RollbackStarted)
	s := senderFixture(t, c)
	r := c.view.Selection.History
	deadline := r.plan.EffectExpiresAt
	calls := 0
	got, err := s.rollbackReview(func() (RollbackInspection, time.Time, error) {
		calls++
		check := s.rollbackInspection()
		if calls == 2 {
			check.ObservedAt = deadline
		}
		return check, time.Unix(check.ObservedAt, 0), nil
	})
	if err != nil || calls != 2 || s.at.Unix() >= deadline || got.ObservedAt != deadline || !got.Evidence.EffectExpired ||
		got.History != "partial" || got.Evidence.RollbackResult != capsule.Missing || got.ObservedState != "effect_present" ||
		!slices.Equal(got.Timeline, s.timeline) {
		t.Fatal("deadline crossing altered the signed history", err)
	}
}

func TestUnresolvedRollbackRequiresFreshOwnedState(t *testing.T) {
	s := unresolvedCase(t, Isolate, true, true)
	for name, change := range map[string]func(*RollbackInspection){
		"stale":           func(c *RollbackInspection) { c.ObservedAt-- },
		"future":          func(c *RollbackInspection) { c.ObservedAt++ },
		"state changed":   func(c *RollbackInspection) { c.StateSHA256 = c.Plan.BeforeSHA256 },
		"unknown":         func(c *RollbackInspection) { c.StateSHA256 = c.HeadSHA256 },
		"effect deadline": func(c *RollbackInspection) { c.Plan.EffectExpiresAt++ },
		"unrelated":       func(c *RollbackInspection) { c.CurrentUnrelatedSHA256 = c.HeadSHA256 },
		"access":          func(c *RollbackInspection) { c.AccessPreserved = false },
		"SSH":             func(c *RollbackInspection) { c.Plan.Access.SSHSHA256 = c.HeadSHA256 },
		"console":         func(c *RollbackInspection) { c.Plan.Access.ConsoleRecoverySHA256 = c.HeadSHA256 },
		"HA":              func(c *RollbackInspection) { c.Plan.Access.HASHA256 = c.HeadSHA256 },
		"owner":           func(c *RollbackInspection) { c.Plan.OwnershipSHA256 = c.HeadSHA256 },
		"epoch":           func(c *RollbackInspection) { c.Plan.Identity.Epoch = "new" },
		"policy":          func(c *RollbackInspection) { c.Plan.PolicyGeneration++ },
		"incident":        func(c *RollbackInspection) { c.IncidentSHA256 = c.HeadSHA256 },
		"target": func(c *RollbackInspection) {
			c.Plan.Scope.TargetRef = "other"
			c.Plan.Scope.TargetSHA256, _ = c.Plan.TargetDigest()
		},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			got, err := s.rollbackReview(func() (RollbackInspection, time.Time, error) {
				calls++
				check := s.rollbackInspection()
				if calls == 2 {
					change(&check)
				}
				return check, s.at, nil
			})
			requireNoRollbackReview(t, got, err)
			if calls != 2 {
				t.Fatal("missed the final inspection")
			}
		})
	}
}

func TestUnresolvedRollbackKeepsNativeCoverageSeparate(t *testing.T) {
	s := unresolvedCase(t, Block, false, false)
	for _, change := range []string{"none", "stale", "epoch", "missing", "health", "clock"} {
		t.Run(change, func(t *testing.T) {
			calls := 0
			got, err := s.rollbackReview(func() (RollbackInspection, time.Time, error) {
				now := s.at.Add(time.Duration(calls) * time.Second)
				calls++
				check := s.rollbackInspection()
				check.ObservedAt = now.Unix()
				check.Coverage = observation.LocalAssessment{
					Identity: check.Plan.Identity, ObservedAt: check.ObservedAt,
					Gaps: observation.FileGaps{Overflow: true},
					Assessment: observation.Assess(observation.Request{}, observation.NativeSources{
						Notifications: observation.NativeObserved, Filtering: observation.NativeUnavailable,
					}),
				}
				if calls == 2 {
					switch change {
					case "stale":
						check.Coverage.ObservedAt--
					case "epoch":
						check.Coverage.Identity.Epoch = "other"
					case "missing":
						check.Coverage = observation.LocalAssessment{}
					case "health":
						check.Coverage.Assessment.Native.Filtering = observation.NativeObserved
					case "clock":
						now = s.at.Add(-time.Nanosecond)
						check.ObservedAt, check.Coverage.ObservedAt = now.Unix(), now.Unix()
					}
				}
				return check, now, nil
			})
			if change != "none" {
				requireNoRollbackReview(t, got, err)
				return
			}
			if err != nil || calls != 2 || got.Coverage.Missing || !got.Coverage.ReducedCoverage ||
				got.Coverage.Disposition != observation.NotRequested || got.Coverage.Native.Filtering != observation.NativeUnavailable ||
				got.Coverage.Native.Notifications != observation.NativeDegraded || got.History != "partial" {
				t.Fatal("fresh coverage changed the historical result", err)
			}
		})
	}
}

func TestUnresolvedRollbackRejectsAmbiguousHistory(t *testing.T) {
	for _, change := range []string{"missing source omitted", "missing file", "reordered", "late custody", "tampered", "commitments", "confirmed", "quarantine"} {
		t.Run(change, func(t *testing.T) {
			var s *outcomeSender
			switch change {
			case "confirmed":
				s = senderFixture(t, newOutcomeCase(t, Block, Applied, Verified, RollbackStarted, RolledBack))
			case "quarantine":
				s = senderFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
			default:
				s = unresolvedCase(t, Block, false, true)
			}
			switch change {
			case "missing source omitted":
				s.view.Basis.RequiredNativeSources = s.view.Basis.RequiredNativeSources[:1]
			case "missing file":
				s.files = s.files[:3]
			case "reordered":
				s.files[2], s.files[3] = s.files[3], s.files[2]
				p := &s.pins.InspectionSHA256
				p[2], p[3] = p[3], p[2]
			case "tampered":
				raw, _, ok := readPrivateEvidence(s.files[3], maxOutcomeBytes)
				if !ok {
					t.Fatal("missing failure file")
				}
				p := s.view.Request.Trust.Expected
				raw = bytes.ReplaceAll(raw, []byte(p.AfterSHA256), []byte(p.BeforeSHA256))
				s.files[3], s.pins.InspectionSHA256[3] = receivedFixture(t, raw), fingerprint(raw)
			case "commitments":
				full := signedReview(t, s.view.Directory, s.view.Request, s.view.Selection.History, WithCommitments)
				s.capsule, s.view.Capsule = receivedFixture(t, full.raw), full.raw
				s.verifier.Trust, s.view.Trust = full.trust, full.trust
				pin := fingerprint(full.raw)
				s.verifier.CapsuleSHA256, s.access.CapsuleSHA256, s.pins.CapsuleSHA256 = pin, pin, pin
			}
			calls := 0
			got, err := s.rollbackReview(func() (RollbackInspection, time.Time, error) {
				calls++
				if change == "late custody" && calls == 2 {
					lease, err := s.source.Custody.Acquire()
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = lease.Close() })
				}
				return s.rollbackInspection(), s.at, nil
			})
			requireNoRollbackReview(t, got, err)
			if change == "late custody" && calls != 2 {
				t.Fatal("missed final custody check")
			}
			raw, err := s.rollbackDisplay()
			requireNoStatus(t, raw, err)
		})
	}
}

func TestRollbackFailureCannotSubstituteAnOutcome(t *testing.T) {
	c := newOutcomeCase(t, Block, Applied, Verified, RollbackStarted)
	r, pin := c.view.Selection.History, c.pins.UnrelatedSHA256
	check := outcomeInspection(r, Failed, pin)
	check.ProcedureSHA256 = r.plan.RollbackSHA256
	if _, _, err := r.PrepareOutcome(pin, check); err != ErrTransition {
		t.Fatal("failure accepted as confirmed outcome")
	}
	for _, change := range []func(*Receipt, *OutcomeInspection){
		func(r *Receipt, i *OutcomeInspection) { r.reviewOnly = true },
		func(r *Receipt, i *OutcomeInspection) { i.StateSHA256 = r.plan.BeforeSHA256 },
		func(r *Receipt, i *OutcomeInspection) { i.ProcedureSHA256 = r.plan.VerificationSHA256 },
		func(r *Receipt, i *OutcomeInspection) { i.Event = RolledBack },
		func(r *Receipt, i *OutcomeInspection) { i.At = r.at - 1 },
		func(r *Receipt, i *OutcomeInspection) { i.AccessPreserved = false },
	} {
		bad, i := r, check
		change(&bad, &i)
		if o, raw, err := bad.PrepareRollbackFailure(pin, i); o != (Observation{}) || raw != nil || err != ErrTransition {
			t.Fatal("a conflicting inspection yielded a rollback record", err)
		}
	}
	s := senderFixture(t, c)
	s.source = journal.CustodiedWindow{}
	got, err := s.rollbackReview(func() (RollbackInspection, time.Time, error) {
		return s.rollbackInspection(), s.at, nil
	})
	requireNoRollbackReview(t, got, err)
}
