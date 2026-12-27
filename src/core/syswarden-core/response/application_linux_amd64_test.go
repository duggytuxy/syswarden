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
)

func applicationCase(t *testing.T, kind string, events ...Event) *outcomeSender {
	t.Helper()
	return senderFixture(t, applicationHistory(t, kind, events...))
}

func applicationHistory(t *testing.T, kind string, events ...Event) *outcomeCase {
	t.Helper()
	last := events[len(events)-1]
	if last == Applied {
		return newOutcomeCase(t, kind, events...)
	}
	c := newOutcomeCase(t, kind, events[:len(events)-1]...)
	r := c.view.Selection.History
	check := outcomeInspection(r, last, c.pins.UnrelatedSHA256)
	if last == Failed {
		check.StateSHA256 = r.plan.BeforeSHA256
	}
	o, raw, err := r.PrepareApplicationFailure(c.pins.UnrelatedSHA256, check)
	if err != nil || len(raw) == 0 || fingerprint(raw) != o.EvidenceSHA256 {
		t.Fatal("lost the private failure inspection", err)
	}
	c.pins.InspectionSHA256[len(c.files)] = o.EvidenceSHA256
	c.files = append(c.files, receivedFixture(t, raw))
	c.timeline = append(c.timeline, OutcomeStep{Event: last, At: check.At})
	next, err := Record(c.view.Directory, r, o)
	if err != nil {
		t.Fatal(err)
	}
	c.checkpoint(t, c.view.Directory, c.view.Request, next)
	return c
}

func (s *outcomeSender) applicationDisplay() ([]byte, error) {
	return s.view.ReadUnverifiedApplication(s.source, s.files, func() (IncidentAccess, OutcomePins, error) {
		return s.access, s.pins, nil
	})
}

func (s *outcomeSender) applicationReview(current func() (EffectInspection, time.Time, error)) (EffectReview, error) {
	return s.verifier.ReviewUnverifiedApplication(s.view.Directory, s.capsule, s.view.Basis, s.files, s.source, current)
}

func TestUnverifiedApplicationAfterReceiptLoss(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		for name, events := range map[string][]Event{
			"interrupted": {Applied}, "partial": {Partial}, "failed": {Failed},
			"applied then partial": {Applied, Partial}, "applied then failed": {Applied, Failed},
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				s := applicationCase(t, kind, events...)
				want, err := s.view.Read(func() (IncidentAccess, error) { return s.access, nil })
				if err != nil {
					t.Fatal(err)
				}
				r := s.view.Selection.History
				s.view.Directory = privateDir(t, s.view.Directory.Name())
				s.view.Selection.History = Receipt{}
				raw, err := s.applicationDisplay()
				var frame IncidentFrame
				history := string(events[len(events)-1])
				if err != nil || !bytes.Equal(raw, want) || json.Unmarshal(raw, &frame) != nil || len(frame.Lines) != 9 ||
					frame.Lines[7] != "History "+history+" / Observation redacted / Rollback not_applicable" {
					t.Fatal("the reconstructed display changed the signed history", err)
				}
				for state, digest := range map[string]string{"original_state": r.plan.BeforeSHA256, "effect_present": r.plan.AfterSHA256} {
					calls := 0
					got, err := s.applicationReview(func() (EffectInspection, time.Time, error) {
						check := s.rollbackInspection()
						now := s.at.Add(time.Duration(calls) * time.Second)
						calls++
						check.StateSHA256, check.ObservedAt = digest, now.Unix()
						return check, now, nil
					})
					if err != nil || calls != 2 || got.History != history || got.Kind != kind ||
						got.ObservedAt != s.at.Unix()+1 || got.ObservedState != state || got.EffectUntil != r.plan.EffectExpiresAt ||
						!slices.Equal(got.Timeline, s.timeline) || !slices.Equal(got.Explanation, frame.Lines[:6]) ||
						!got.Evidence.Authentic || got.Evidence.Complete || got.Evidence.Observation != capsule.Redacted ||
						got.Evidence.RollbackResult != capsule.NotApplicable || !got.Coverage.Missing {
						t.Fatal("a point measurement changed an incomplete history", err)
					}
					if data, err := json.Marshal(got); err != nil || string(data) != "{}" {
						t.Fatal("private comparison became an export")
					}
				}
				s.refuse(t, s.authorize)
				data, err := s.readStatus(false)
				requireNoStatus(t, data, err)
				if resumed, err := Recover(s.view.Directory, r.plan, r.approvalHash, r.head); err != nil || resumed != r {
					t.Fatal("comparison changed the protected history", err)
				}
			})
		}
	}
}

func TestUnverifiedApplicationRequiresOriginalPlaybook(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		s := applicationCase(t, kind, Applied, Partial)
		for _, change := range []string{"target", "owner", "incident", "safeguard", "unrelated", "access", "stale", "state", "inspection"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				calls := 0
				result, err := s.applicationReview(func() (EffectInspection, time.Time, error) {
					calls++
					c := s.rollbackInspection()
					if calls == 2 {
						switch change {
						case "target":
							switch kind {
							case Block:
								c.Plan.Address = "192.0.2.199"
							case Isolate:
								c.Plan.Scope.TargetRef = "other"
							case Quarantine:
								c.Plan.Artifact.ObjectID = "replacement"
							}
							digest, err := c.Plan.TargetDigest()
							if err != nil || digest == c.Plan.Scope.TargetSHA256 {
								t.Fatal("invalid substitute target", err)
							}
							c.Plan.Scope.TargetSHA256 = digest
						case "owner":
							c.Plan.OwnershipSHA256 = c.HeadSHA256
						case "incident":
							c.IncidentSHA256 = c.HeadSHA256
						case "safeguard":
							if kind == Quarantine {
								c.Plan.Artifact.RecoverySHA256 = c.HeadSHA256
							} else {
								c.Plan.Access.HASHA256 = c.HeadSHA256
							}
						case "unrelated":
							c.CurrentUnrelatedSHA256 = c.HeadSHA256
						case "access":
							c.AccessPreserved = false
						case "stale":
							c.ObservedAt--
						case "state":
							c.StateSHA256 = c.Plan.BeforeSHA256
						case "inspection":
							c.InspectionSHA256[1] = c.HeadSHA256
						}
					}
					return c, s.at, nil
				})
				if calls != 2 || err != ErrProjection || !reflect.DeepEqual(result, EffectReview{}) {
					t.Fatal("released a comparison after a changed inspection", err)
				}
			})
		}
	}
}

func TestUnverifiedApplicationRefusesSubstitutedHistory(t *testing.T) {
	for _, change := range []string{"missing", "reordered", "replacement", "verified", "rollback", "pending"} {
		t.Run(change, func(t *testing.T) {
			var s *outcomeSender
			switch change {
			case "verified":
				s = senderFixture(t, newOutcomeCase(t, Block, Applied, Verified))
			case "rollback":
				s = unresolvedCase(t, Block, false, true)
			case "pending":
				s = senderFixture(t, newOutcomeCase(t, Quarantine))
			default:
				s = applicationCase(t, Isolate, Applied, Failed)
				switch change {
				case "missing":
					s.files = s.files[:1]
					s.pins.InspectionSHA256[1] = ""
				case "reordered":
					s.files[0], s.files[1] = s.files[1], s.files[0]
					p := &s.pins.InspectionSHA256
					p[0], p[1] = p[1], p[0]
				case "replacement":
					raw, _, ok := readPrivateEvidence(s.files[1], maxOutcomeBytes)
					if !ok {
						t.Fatal("missing inspection")
					}
					plan := s.view.Request.Trust.Expected
					other := bytes.ReplaceAll(raw, []byte(plan.BeforeSHA256), []byte(plan.AfterSHA256))
					s.files[1], s.pins.InspectionSHA256[1] = receivedFixture(t, other), fingerprint(other)
				}
			}
			result, err := s.applicationReview(func() (EffectInspection, time.Time, error) {
				return s.rollbackInspection(), s.at, nil
			})
			if err != ErrProjection || !reflect.DeepEqual(result, EffectReview{}) {
				t.Fatal("released an unrelated or substituted history", err)
			}
			data, err := s.applicationDisplay()
			requireNoStatus(t, data, err)
		})
	}
}

func TestUnverifiedApplicationFailureRequiresPrivateInspection(t *testing.T) {
	c := newOutcomeCase(t, Quarantine, Applied)
	r, pin := c.view.Selection.History, c.pins.UnrelatedSHA256
	check := outcomeInspection(r, Failed, pin)
	for _, change := range []func(*Receipt, *OutcomeInspection){
		func(r *Receipt, _ *OutcomeInspection) { r.reviewOnly = true },
		func(_ *Receipt, i *OutcomeInspection) { i.Event = Verified },
		func(_ *Receipt, i *OutcomeInspection) { i.Artifact.ObjectID = "replacement" },
		func(_ *Receipt, i *OutcomeInspection) { i.AccessPreserved = false },
		func(_ *Receipt, i *OutcomeInspection) { i.StateSHA256 = pin },
		func(_ *Receipt, i *OutcomeInspection) { i.ProcedureSHA256 = r.plan.RollbackSHA256 },
		func(_ *Receipt, i *OutcomeInspection) { i.UnrelatedSHA256 = r.plan.AfterSHA256 },
	} {
		copyReceipt, inspection := r, check
		change(&copyReceipt, &inspection)
		if got, raw, err := copyReceipt.PrepareApplicationFailure(pin, inspection); err != ErrTransition || got != (Observation{}) || raw != nil {
			t.Fatal("invalid inspection yielded a private record", err)
		}
	}
	if _, _, err := r.PrepareOutcome(pin, check); err != ErrTransition {
		t.Fatal("failed application entered the verified outcome path")
	}
}
