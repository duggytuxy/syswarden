package v5

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func blockFixture(t *testing.T) (BlockRecords, BlockSelection, time.Time) {
	t.Helper()
	ctx := decisionContext(t, "native-ip.json")
	r := BlockRecords{Event: ctx.Event, Decision: decisionFixture(t, "decision-block.json"),
		Outcome: actionFixture(t, "action-verified.json"), Control: controlFixture(t, "control-effective.json")}
	r.Event.PolicyRef = r.Decision.PolicyRef
	r.Event.ActionRef = Field{Present, r.Outcome.ActionID}
	r.Event.ControlRef = Field{Present, r.Control.Scope.ControlID}
	r.Decision.Input.EventSHA256, _ = DecisionEventSHA256(r.Event)
	r.Outcome.ClockQuality, r.Decision.ClockQuality = "synchronized", "synchronized"
	r.Outcome.RecordedAt = "2026-01-01T00:00:03Z"
	r.Control.ActionRef = Field{Present, r.Outcome.OutcomeID}
	p, err := r.Pins()
	if err != nil {
		t.Fatal(err)
	}
	return r, BlockSelection{Pins: p, Attempt: actionContext(t), Address: r.Event.Subject.Address.Value,
		PolicyRef: ctx.PolicyRef, PolicySHA256: ctx.PolicySHA256, ObserverID: r.Control.ObserverID, MaxAge: time.Minute}, controlContext(t).Now
}

func TestBlockSelectionRequiresResolvedPolicyPlanAndTarget(t *testing.T) {
	for _, field := range []string{"policy", "plan", "target"} {
		t.Run(field, func(t *testing.T) {
			r, s, now := blockFixture(t)
			empty := strings.Repeat("0", 64)
			switch field {
			case "policy":
				s.PolicySHA256, r.Decision.PolicySHA256.Value = empty, empty
			case "plan":
				s.Attempt.PlanSHA256, r.Outcome.PlanSHA256 = empty, empty
			case "target":
				s.Attempt.ExpectedScope.TargetSHA256 = empty
				r.Outcome.Scope.TargetSHA256, r.Control.Scope.TargetSHA256 = empty, empty
			}
			// Even matching historical records and freshly computed pins
			// cannot supply a missing authority binding.
			var err error
			s.Pins, err = r.Pins()
			if err != nil {
				t.Fatal("historical record encoding changed", err)
			}
			g := BlockDisclosure{Selection: s, Scope: strings.Repeat("a", 64), Revision: 1,
				InvestigationSHA256: [32]byte{1}, ValidFrom: now, ValidUntil: now.Add(time.Second),
				ReadAddress: true, ReadReason: true, ReadControl: true}
			if s.Validate() != ErrBlockReview || g.ValidateForRead(now) != ErrBlockReview {
				t.Fatal("unresolved selection reached private lookup")
			}
			if got, err := ReviewBlock(r, s, now); err != ErrBlockReview || got != (BlockReview{}) {
				t.Fatal("unresolved selection disclosed a review")
			}
		})
	}
}

func TestBlockReviewRequiresExactRecords(t *testing.T) {
	r, s, now := blockFixture(t)
	if v, err := ReviewBlock(r, s, now); err != nil || v.Current != "effective" || v.Outcome != "verified" || v.Address != s.Address {
		t.Fatal(v, err)
	}
	for _, change := range []func(*BlockRecords){
		func(x *BlockRecords) { x.Outcome.OutcomeID = "outcome.other" },
		func(x *BlockRecords) { x.Control.ActionRef.Value = x.Outcome.ActionID },
		func(x *BlockRecords) { x.Event.ObservationCode.Value = "SIMULATED-BAN" },
		func(x *BlockRecords) { x.Event.ObservationCode.Value = "SHADOW-ALERT" },
		func(x *BlockRecords) { x.Event.ActionRef.Value = "other" },
		func(x *BlockRecords) { x.Event.ControlRef.Value = "other" },
		func(x *BlockRecords) { x.Event.PolicyRef.Value = "other" },
		func(x *BlockRecords) { x.Event.Subject.Address.Value = "192.0.2.111" },
		func(x *BlockRecords) { x.Outcome.AttemptID = "other" },
		func(x *BlockRecords) { x.Outcome.PlanSHA256 = x.Decision.PolicySHA256.Value },
		func(x *BlockRecords) { x.Control.Scope.OwnerID = "other" },
		func(x *BlockRecords) { x.Control.Identity.Epoch = "other" },
		func(x *BlockRecords) { x.Control.ObserverID = "other" },
		func(x *BlockRecords) { x.Control.ActionRef.Value = "other" },
		func(x *BlockRecords) { x.Decision.Verdict.Value = "observe" },
		func(x *BlockRecords) { x.Decision.Input.EventID = "other" },
	} {
		x, p := r, s
		change(&x)
		if got, err := ReviewBlock(x, p, now); err == nil || got != (BlockReview{}) {
			t.Fatal("changed records accepted")
		}
		// Even a separately signed coherent event cannot change the approved target.
		x.Decision.Input.EventSHA256, _ = DecisionEventSHA256(x.Event)
		var err error
		p.Pins, err = x.Pins()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ReviewBlock(x, p, now); err == nil || got != (BlockReview{}) {
			t.Fatal("changed selection accepted")
		}
	}
}

func TestBlockReviewExpiresAtEarliestBoundary(t *testing.T) {
	orig, sel, now := blockFixture(t)
	for _, test := range []struct {
		name    string
		seconds int
		edit    func(*BlockRecords, *BlockSelection)
	}{
		{"age", 68, func(*BlockRecords, *BlockSelection) {}},
		{"statement", 70, func(_ *BlockRecords, s *BlockSelection) { s.MaxAge = 2 * time.Minute }},
		{"effect", 30, func(r *BlockRecords, _ *BlockSelection) { r.Control.EffectExpiresAt.Value = "2026-01-01T00:00:30Z" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, s := orig, sel
			test.edit(&r, &s)
			s.Pins, _ = r.Pins()
			limit := now.Add(time.Duration(test.seconds-20) * time.Second)
			v, err := ReviewBlock(r, s, limit.Add(-time.Nanosecond))
			if err != nil || v.Current != "effective" || !v.EvidenceUntil.Equal(limit) {
				t.Fatal(v, err)
			}
			after, err := ReviewBlock(r, s, limit)
			if err != nil || after.Outcome != "verified" || after.Current != "unverified" || !after.EvidenceUntil.IsZero() || after.ExpiresAt != "" {
				t.Fatal(after, err)
			}
		})
	}
	for _, change := range []func(*BlockRecords){
		func(r *BlockRecords) { r.Control.ClockQuality = "unknown" },
		func(r *BlockRecords) { r.Control.ObservedAt.Value = "2026-01-01T00:00:02Z" },
		func(r *BlockRecords) { r.Outcome.ClockQuality = "unknown" },
		func(r *BlockRecords) { r.Decision.ClockQuality = "unknown" },
		func(r *BlockRecords) { r.Control.EffectExpiresAt = Field{State: Missing} },
		func(r *BlockRecords) {
			r.Control = controlFixture(t, "control-cached.json")
			r.Control.ActionRef = Field{Present, r.Outcome.OutcomeID}
		},
	} {
		r, s := orig, sel
		change(&r)
		s.Pins, _ = r.Pins()
		if v, err := ReviewBlock(r, s, now); err != nil || v.Current != "unverified" || v.Outcome != "verified" {
			t.Fatal(v, err)
		}
	}
	orig.Control = controlFixture(t, "control-absent.json")
	orig.Control.ActionRef = Field{Present, orig.Outcome.OutcomeID}
	sel.Pins, _ = orig.Pins()
	if v, err := ReviewBlock(orig, sel, now); err != nil || v.Current != "absent" || v.ExpiresAt != "" || v.Outcome != "verified" {
		t.Fatal(v, err)
	}
}

func TestBlockVerificationGapNeverConfirmsRemoval(t *testing.T) {
	r, s, now := blockFixture(t)
	for _, gap := range []string{"stale", "incomplete", "chronology", "effect_elapsed", "effect_unknown"} {
		t.Run(gap, func(t *testing.T) {
			x, sel := r, s
			switch gap {
			case "stale":
				sel.MaxAge = 12 * time.Second
			case "incomplete":
				x.Control.ClockQuality = "unknown"
			case "chronology":
				x.Control.ObservedAt.Value = "2026-01-01T00:00:02Z"
			case "effect_elapsed":
				x.Control.EffectExpiresAt.Value = now.UTC().Format(time.RFC3339)
			case "effect_unknown":
				x.Control.EffectExpiresAt = Field{State: Missing}
			}
			pins, err := x.Pins()
			if err != nil {
				t.Fatal(err)
			}
			sel.Pins = pins
			view, err := ReviewBlock(x, sel, now)
			if err != nil || view.Gap != gap || view.Current != "unverified" || view.Outcome != "verified" ||
				view.ObservedAt != "" || view.CollectedAt != "" || view.ExpiresAt != "" || !view.EvidenceUntil.IsZero() {
				t.Fatal(view, err)
			}
			sel.Pins.Event[0] ^= 1
			if leaked, err := ReviewBlock(x, sel, now); err == nil || leaked != (BlockReview{}) {
				t.Fatal("unbound diagnostic")
			}
		})
	}
}

func TestBlockReviewBindsPrivateCollectionTime(t *testing.T) {
	r, selection, now := blockFixture(t)
	observed, err := time.Parse(time.RFC3339Nano, r.Control.ObservedAt.Value)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"effective", "absent"} {
		r.Control.State.Value = state
		if state == "absent" {
			r.Control.EffectExpiresAt = Field{State: NotApplicable}
		}
		for _, collected := range []time.Time{observed.Add(-time.Nanosecond), observed, now, now.Add(time.Nanosecond)} {
			r.Control.CollectedAt = collected.UTC().Format(time.RFC3339Nano)
			if got, err := ReviewBlock(r, selection, now); err != ErrBlockReview || got != (BlockReview{}) {
				t.Fatal("collection changed without a new binding")
			}
			selection.Pins, err = r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			view, err := ReviewBlock(r, selection, now)
			if err != nil {
				t.Fatal(err)
			}
			if collected.Before(observed) || collected.After(now) {
				if view.Current != "unverified" || view.Gap != "chronology" || view.CollectedAt != "" || view.ObservedAt != "" {
					t.Fatal("unverified report disclosed timing")
				}
			} else if view.Current != state || view.CollectedAt != r.Control.CollectedAt ||
				!view.EvidenceUntil.Equal(observed.Add(selection.MaxAge)) {
				t.Fatal("collection renewed or replaced the observation")
			}
			if raw, err := json.Marshal(view); err != nil || string(raw) != "{}" {
				t.Fatal("private review escaped through JSON")
			}
		}
	}
}

func TestBlockEvidenceIdentifiesAllLimitingClocks(t *testing.T) {
	orig, sel, now := blockFixture(t)
	for _, test := range []struct {
		name   string
		limits BlockEvidenceLimits
	}{
		{"age", BlockEvidenceLimits{Age: true}},
		{"report", BlockEvidenceLimits{Report: true}},
		{"effect", BlockEvidenceLimits{Effect: true}},
		{"all", BlockEvidenceLimits{Age: true, Report: true, Effect: true}},
		{"age and report", BlockEvidenceLimits{Age: true, Report: true}},
		{"absence", BlockEvidenceLimits{Report: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, s := orig, sel
			if test.name == "absence" {
				r.Control = controlFixture(t, "control-absent.json")
				r.Control.ActionRef = Field{Present, r.Outcome.OutcomeID}
			}
			observed, err := time.Parse(time.RFC3339Nano, r.Control.ObservedAt.Value)
			if err != nil {
				t.Fatal(err)
			}
			end := now.Add(5*time.Second + time.Nanosecond)
			if test.limits.Age {
				s.MaxAge = end.Sub(observed)
			}
			if test.limits.Report {
				r.Control.ValidUntil = end.Format(time.RFC3339Nano)
			}
			if test.limits.Effect {
				r.Control.EffectExpiresAt.Value = end.Format(time.RFC3339Nano)
			}
			s.Pins, err = r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			got, err := ReviewBlock(r, s, end.Add(-time.Nanosecond))
			if err != nil || got.Current != r.Control.State.Value || got.Limits != test.limits || !got.EvidenceUntil.Equal(end) {
				t.Fatal("wrong limiting clock", got, err)
			}
			got, err = ReviewBlock(r, s, end)
			if err != nil || got.Outcome != "verified" || got.Current != "unverified" || got.Limits != (BlockEvidenceLimits{}) || !got.EvidenceUntil.IsZero() {
				t.Fatal("limit survived loss of verification", got, err)
			}
		})
	}
}

func TestBlockReviewRequiresMeasurementAcrossAttemptDeadline(t *testing.T) {
	for _, state := range []string{"effective", "absent"} {
		r, s, now := blockFixture(t)
		s.AttemptUntil = now.Unix()
		r.Control.State.Value = state
		if state == "absent" {
			r.Control.EffectExpiresAt = Field{State: NotApplicable}
		}
		s.Pins, _ = r.Pins()
		before, err := ReviewBlock(r, s, now.Add(-time.Nanosecond))
		if err != nil || before.Current != state || !before.AttemptDeadline.Equal(now) ||
			!before.EvidenceUntil.Equal(now) || before.Limits != (BlockEvidenceLimits{Attempt: true}) {
			t.Fatal("attempt did not bound the observation", before, err)
		}
		r.Control.CollectedAt = now.Format(time.RFC3339)
		for _, offset := range []time.Duration{-time.Nanosecond, 0} {
			r.Control.ObservedAt.Value = now.Add(offset).Format(time.RFC3339Nano)
			s.Pins, err = r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			review, err := ReviewBlock(r, s, now)
			if err != nil || review.Outcome != "verified" {
				t.Fatal("history changed at the deadline", err)
			}
			if offset == 0 {
				if review.Current != state || review.Limits.Attempt || !review.AttemptDeadline.Equal(now) ||
					!review.EvidenceUntil.After(now) {
					t.Fatal("lost the independent measurement")
				}
			} else if review.Current != "unverified" || review.Gap != "attempt_elapsed" ||
				!review.AttemptDeadline.IsZero() || !review.EvidenceUntil.IsZero() || review.ObservedAt != "" ||
				review.CollectedAt != "" || review.ExpiresAt != "" || review.Limits != (BlockEvidenceLimits{}) {
				t.Fatal("collection renewed a pre-deadline measurement")
			}
			if raw, err := json.Marshal(review); err != nil || string(raw) != "{}" {
				t.Fatal("private comparison escaped")
			}
		}
	}
	r, s, now := blockFixture(t)
	s.AttemptUntil = now.Unix() + 48
	r.Control.EffectExpiresAt.Value = now.Add(48 * time.Second).Format(time.RFC3339)
	s.Pins, _ = r.Pins()
	review, err := ReviewBlock(r, s, now)
	if err != nil || review.Limits != (BlockEvidenceLimits{Age: true, Attempt: true, Effect: true}) {
		t.Fatal("lost a simultaneous limit")
	}
	for _, invalid := range []int64{-1, 253402300800} {
		s.AttemptUntil = invalid
		if s.Validate() == nil {
			t.Fatal("unrepresentable attempt deadline")
		}
	}
}

func TestBlockReviewChecksExpiryDifference(t *testing.T) {
	records, selection, now := blockFixture(t)
	deadline := now.Add(100 * time.Second)
	for _, test := range []struct {
		relation string
		offset   time.Duration
		finite   bool
	}{
		{"earlier", -time.Nanosecond, true},
		{"later", time.Nanosecond, true},
		{"aligned", 0, true},
		{"absent", 0, false},
		{"no_expiry", 0, false},
		{"no_deadline", 0, false},
	} {
		t.Run(test.relation, func(t *testing.T) {
			r, s := records, selection
			s.AttemptUntil = deadline.Unix()
			r.Control.EffectExpiresAt.Value = deadline.Add(test.offset).Format(time.RFC3339Nano)
			switch test.relation {
			case "no_deadline":
				s.AttemptUntil = 0
			case "absent", "no_expiry":
				r.Control.EffectExpiresAt = Field{State: NotApplicable}
				if test.relation == "absent" {
					r.Control.State.Value = "absent"
				}
			}
			var err error
			s.Pins, err = r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			review, err := ReviewBlock(r, s, now)
			if err != nil || review.ExpiryRelation != test.relation {
				t.Fatal("wrong review", err)
			}
			expiry, d, err := review.CheckExpiry()
			finite := !expiry.IsZero() && !review.AttemptDeadline.IsZero()
			if err != nil || finite != test.finite || d != test.offset.Abs() || !expiry.IsZero() && expiry.Format(time.RFC3339Nano) != review.ExpiresAt {
				t.Fatal("wrong comparison", d, expiry, err)
			}
			for _, edit := range []func(*BlockReview){
				func(x *BlockReview) { x.ExpiryRelation = "" },
				func(x *BlockReview) {
					x.ExpiryRelation = "later"
					if test.relation == "later" {
						x.ExpiryRelation = "earlier"
					}
				},
				func(x *BlockReview) { x.AttemptDeadline = deadline.Add(time.Nanosecond) },
				func(x *BlockReview) { x.ExpiresAt = "2026-01-01T00:02:00.0Z" },
				func(x *BlockReview) { x.Gap = "stale" },
				func(x *BlockReview) { x.Current = "unverified" },
			} {
				x := review
				edit(&x)
				if expiry, d, err := x.CheckExpiry(); err != ErrBlockReview || !expiry.IsZero() || d != 0 {
					t.Fatal("disputed difference", d, expiry, err)
				}
			}
		})
	}
}
