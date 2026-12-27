package fleetconsole

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func blockPageFixture(t *testing.T) (v5.BlockRecords, BlockAccess, time.Time) {
	t.Helper()
	read := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return bytes.TrimSpace(b)
	}
	e, err := v5.DecodeEvent(read(os.ReadFile("../../contracts/v5/testdata/native-ip.json")))
	if err != nil {
		t.Fatal(err)
	}
	d, err := v5.DecodePolicyDecision(read(os.ReadFile("../../contracts/v5/testdata/decision-block.json")))
	if err != nil {
		t.Fatal(err)
	}
	a, err := v5.DecodeActionOutcome(read(os.ReadFile("../../contracts/v5/testdata/action-verified.json")))
	if err != nil {
		t.Fatal(err)
	}
	c, err := v5.DecodeControlSnapshot(read(os.ReadFile("../../contracts/v5/testdata/control-effective.json")))
	if err != nil {
		t.Fatal(err)
	}
	e.ActionRef = v5.Field{State: v5.Present, Value: a.ActionID}
	e.ControlRef = v5.Field{State: v5.Present, Value: c.Scope.ControlID}
	e.PolicyRef = d.PolicyRef
	e.Layer = v5.Field{State: v5.Present, Value: "L7"}
	c.ActionRef = v5.Field{State: v5.Present, Value: a.OutcomeID}
	a.RecordedAt = "2026-01-01T00:00:04Z"
	d.ClockQuality, a.ClockQuality = "synchronized", "synchronized"
	d.Input.EventSHA256, err = v5.DecisionEventSHA256(e)
	if err != nil {
		t.Fatal(err)
	}
	d.ReasonCode.Value = "request-rate-limit"
	r := v5.BlockRecords{Event: e, Decision: d, Outcome: a, Control: c}
	pins, err := r.Pins()
	if err != nil {
		t.Fatal(err)
	}
	_, access, _ := alertFixture(t)
	at := time.Date(2026, 1, 1, 0, 0, 15, 0, time.UTC)
	s := access.Session
	s.IssuedAt, s.AuthenticatedAt, s.LastInteraction, s.CheckedAt, s.ExpiresAt = at.Add(-time.Hour), at.Add(-time.Minute), at, at, at.Add(time.Hour)
	g := BlockGrant{Principal: s.Principal, SessionSHA256: s.SessionSHA256, Role: s.Role, Policy: s.Policy,
		Enabled: true, ReadBlock: true, ReadAddress: true, ReadReason: true, ReadControl: true,
		ValidFrom: at, ValidUntil: at.Add(30 * time.Second),
		Selection: v5.BlockSelection{Pins: pins, Address: e.Subject.Address.Value, PolicyRef: d.PolicyRef.Value, PolicySHA256: d.PolicySHA256.Value,
			ObserverID: c.ObserverID, MaxAge: time.Minute,
			Attempt: v5.ActionReadContext{ExpectedIdentity: a.Identity, ExpectedScope: a.Scope, ActionID: a.ActionID, AttemptID: a.AttemptID, PlanRef: a.PlanRef, PlanSHA256: a.PlanSHA256}}}
	return r, BlockAccess{Session: s, Grant: g}, at
}

func TestBlockPageRequiresExactDisclosure(t *testing.T) {
	r, a, at := blockPageFixture(t)
	read := func() (BlockAccess, time.Time, error) { return a, at, nil }
	data, err := RenderBlock(r, read)
	if err != nil {
		t.Fatal(err)
	}
	for _, term := range []string{"<dd>Active</dd>", "<dd>verified</dd>", a.Grant.Selection.Address, "request-rate-limit", "00:02:00Z", "00:01:08Z", "Supervisor"} {
		if !strings.Contains(string(data), term) {
			t.Fatal("missing", term)
		}
	}
	for _, term := range []string{r.Control.ObserverID, r.Outcome.PlanSHA256, r.Event.EventID.Value, r.Control.Scope.OwnerID, r.Outcome.ActionID, "<script", "<form"} {
		if strings.Contains(string(data), term) {
			t.Fatal("unauthorized detail")
		}
	}
	for _, edit := range []func(*BlockAccess){
		func(x *BlockAccess) { x.Grant.ReadAddress = false }, func(x *BlockAccess) { x.Grant.ReadReason = false },
		func(x *BlockAccess) { x.Grant.ReadBlock = false }, func(x *BlockAccess) { x.Grant.ReadControl = false },
		func(x *BlockAccess) { x.Session.Revoked = true }, func(x *BlockAccess) { x.Grant.Role = "admin" },
		func(x *BlockAccess) { x.Grant.Selection.Pins.Control[0] ^= 1 }, func(x *BlockAccess) { x.Grant.Selection.Address = "192.0.2.11" },
		func(x *BlockAccess) { x.Session.Policy.Ref = "other" }, func(x *BlockAccess) { x.Session.Principal.SubjectSHA256[0] ^= 1 },
		func(x *BlockAccess) { x.Session.Role = "approver"; x.Grant.Role = "approver" },
	} {
		for _, step := range []int{1, 2} {
			calls := 0
			data, err := RenderBlock(r, func() (BlockAccess, time.Time, error) {
				b := a
				calls++
				if calls == step {
					edit(&b)
				}
				return b, at, nil
			})
			if err == nil || data != nil {
				t.Fatal("disclosure survived missing grant", step)
			}
		}
	}
	a.Grant.Selection.MaxAge = 8 * time.Second
	now := at
	data, err = RenderBlock(r, func() (BlockAccess, time.Time, error) { start := now; now = now.Add(time.Second); return a, start, nil })
	if err == nil || data != nil {
		t.Fatal("stale live state at delivery")
	}
	at = now
	data, err = RenderBlock(r, read)
	if err != nil || !bytes.Contains(data, []byte("<dd>Unverified</dd>")) || bytes.Contains(data, []byte("00:02:00Z")) {
		t.Fatal("stale state not withheld", err)
	}
}

func TestBlockPageExplainsVerifierCollectionTime(t *testing.T) {
	for _, scenario := range []string{"active", "absent", "stale", "future", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			if scenario == "absent" {
				r.Control.State.Value = "absent"
				r.Control.EffectExpiresAt = v5.Field{State: v5.NotApplicable}
			}
			if scenario == "future" {
				r.Control.CollectedAt = at.Add(time.Nanosecond).Format(time.RFC3339Nano)
			}
			if scenario == "stale" {
				a.Grant.Selection.MaxAge = 7 * time.Second
			}
			pins, err := r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			a.Grant.Selection.Pins = pins
			calls := 0
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) {
				calls++
				if calls == 2 && scenario == "revoked" {
					a.Grant.ReadControl = false
				}
				return a, at, nil
			})
			if scenario == "revoked" {
				if err == nil || page != nil {
					t.Fatal("review released after revocation")
				}
				return
			}
			if err != nil || bytes.Contains(page, []byte(r.Control.CollectedAt)) || bytes.Contains(page, []byte(r.Control.ObserverID)) {
				t.Fatal("unexpected refusal or private report disclosure", err)
			}
			verified := scenario == "active" || scenario == "absent"
			for _, text := range []string{
				"<summary>Observation age breakdown</summary>",
				"<dt>Observation to collection</dt><dd>2s</dd>",
				"<dt>Collection to assessment</dt><dd>5s</dd>",
				"Collection does not reset the observation age.",
			} {
				if bytes.Contains(page, []byte(text)) != verified {
					t.Fatal("wrong timing disclosure", text)
				}
			}
		})
	}
}

func TestBlockPageExplainsOutcomeAndObservation(t *testing.T) {
	for _, scenario := range []string{"active", "failed", "rolled_back", "expired", "absent", "stale", "reversed", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			wantActive, wantAbsent, wantTime := false, false, true
			switch scenario {
			case "failed", "rolled_back", "expired":
				r.Outcome.State = scenario
				wantActive = true
				if scenario == "expired" {
					a.Grant.Selection.AttemptUntil = at.Add(-11 * time.Second).Unix()
				}
			case "absent":
				r.Control.State.Value = "absent"
				r.Control.EffectExpiresAt = v5.Field{State: v5.NotApplicable}
				wantAbsent = true
			case "stale":
				a.Grant.Selection.MaxAge = 7 * time.Second
				wantTime = false
			case "reversed":
				r.Outcome.RecordedAt = "2026-01-01T00:00:08.000000001Z"
				wantTime = false
			}
			pins, err := r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			a.Grant.Selection.Pins = pins
			calls := 0
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) {
				calls++
				if calls == 2 && scenario == "revoked" {
					a.Grant.Revoked = true
				}
				return a, at, nil
			})
			if scenario == "revoked" {
				if err == nil || page != nil {
					t.Fatal("revocation left a visible timeline")
				}
				return
			}
			if err != nil || !bytes.Contains(page, []byte(r.Outcome.RecordedAt)) {
				t.Fatal("missing history", err)
			}
			for label, want := range map[string]bool{
				"<dt>Outcome to observation</dt>":               wantTime,
				"<dt>Outcome to observation</dt><dd>4s</dd>":    wantTime,
				"The time when enforcement changed is unknown.": wantTime,
				"The verifier found an active control.":         wantActive,
				"The verifier found no control for this owner.": wantAbsent,
				"<dd>Unverified</dd>":                           !wantTime,
				r.Control.ObserverID:                            false,
			} {
				if bytes.Contains(page, []byte(label)) != want {
					t.Fatal("incorrect guidance", label)
				}
			}
		})
	}
}

func TestBlockPageRequiresPositiveExpiryEvidence(t *testing.T) {
	for _, spec := range []struct{ state, label string }{
		{v5.NotApplicable, "<dd>No expiry</dd>"}, {v5.Missing, "<dd>Unverified</dd>"},
	} {
		r, a, at := blockPageFixture(t)
		r.Control.EffectExpiresAt = v5.Field{State: spec.state}
		pins, err := r.Pins()
		if err != nil {
			t.Fatal(err)
		}
		a.Grant.Selection.Pins = pins
		data, err := RenderBlock(r, func() (BlockAccess, time.Time, error) { return a, at, nil })
		if err != nil || !bytes.Contains(data, []byte(spec.label)) || (spec.state == v5.Missing && bytes.Contains(data, []byte("No expiry"))) {
			t.Fatal("incorrect expiry status", spec.state, err)
		}
	}
}

func TestBlockReviewUsesEarliestViewerOrEvidenceDeadline(t *testing.T) {
	for _, phase := range []string{"session", "check", "privilege", "grant", "evidence", "tie"} {
		t.Run(phase, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			end := at.Add(3*time.Second + time.Millisecond)
			a.Grant.ValidUntil = at.Add(60 * time.Second)
			want := "Confirm access again"
			switch phase {
			case "session":
				a.Session.ExpiresAt = end
			case "check":
				a.Session.CheckedAt = end.Add(-time.Minute)
			case "privilege":
				a.Session.AuthenticatedAt = end.Add(-5 * time.Minute)
			case "grant":
				a.Grant.ValidUntil = end
			case "evidence", "tie":
				end = time.Date(2026, 1, 1, 0, 1, 8, 0, time.UTC)
				want = "Request a fresh observation"
				if phase == "tie" {
					a.Grant.ValidUntil = end
					want = "Check access and request a fresh observation"
				}
			}
			render := func(last time.Time) ([]byte, error) {
				i := 0
				return RenderBlock(r, func() (BlockAccess, time.Time, error) {
					i++
					if i == 1 {
						return a, at, nil
					}
					return a, last, nil
				})
			}
			got, err := render(end.Add(-time.Nanosecond))
			if err != nil || !bytes.Contains(got, []byte(want)) || !bytes.Contains(got, []byte("Review ends by <time>"+end.Format(time.RFC3339Nano))) || !bytes.Contains(got, []byte("Evidence valid until")) {
				t.Fatal("wrong review guidance", err)
			}
			if got, err := render(end); err == nil || got != nil {
				t.Fatal("expired view escaped")
			}
		})
	}
}

func TestBlockPageExplainsEvidenceDeadline(t *testing.T) {
	for _, test := range []string{"age", "report", "effect", "tie", "stale"} {
		t.Run(test, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			limit := at.Add(10 * time.Second).Format(time.RFC3339Nano)
			if test == "report" || test == "tie" {
				r.Control.ValidUntil = limit
			}
			if test == "effect" || test == "tie" {
				r.Control.EffectExpiresAt.Value = limit
			}
			if test == "tie" {
				a.Grant.Selection.MaxAge = 17 * time.Second
			}
			if test == "stale" {
				a.Grant.Selection.MaxAge = 7 * time.Second
			}
			pins, err := r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			a.Grant.Selection.Pins = pins
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) { return a, at, nil })
			if err != nil {
				t.Fatal(err)
			}
			for clock, phrase := range map[string]string{
				"age":    "observation reaches its age limit",
				"report": "verifier report expires",
				"effect": "reported block lifetime ends",
			} {
				if bytes.Contains(page, []byte(phrase)) != (test == clock || test == "tie") {
					t.Fatal("wrong deadline explanation", clock)
				}
			}
			if bytes.Contains(page, []byte("At the evidence deadline")) == (test == "stale") ||
				bytes.Contains(page, []byte(r.Control.ObserverID)) {
				t.Fatal("unverified or private detail escaped")
			}
		})
	}
}

func TestBlockPageShowsTimingAtAssessmentOnly(t *testing.T) {
	for _, scenario := range []string{"grant", "evidence", "absence", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			evidence, review := "53s", "30s"
			switch scenario {
			case "evidence":
				a.Grant.Selection.MaxAge = 7*time.Second + time.Nanosecond
				evidence, review = "under 1s", "under 1s"
			case "absence":
				r.Control.State.Value = "absent"
				r.Control.EffectExpiresAt = v5.Field{State: v5.NotApplicable}
				pins, err := r.Pins()
				if err != nil {
					t.Fatal(err)
				}
				a.Grant.Selection.Pins = pins
			case "expired":
				a.Grant.Selection.MaxAge = 7 * time.Second
			}
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) { return a, at, nil })
			if err != nil {
				t.Fatal(err)
			}
			for label, value := range map[string]string{
				"Observation age": "7s", "Evidence left at assessment": evidence, "Review left at assessment": review,
			} {
				if scenario == "expired" {
					if bytes.Contains(page, []byte(label)) || !bytes.Contains(page, []byte("<dd>Unverified</dd>")) {
						t.Fatal("expired review retained a duration", label)
					}
				} else if !bytes.Contains(page, []byte("<dt>"+label+"</dt><dd>"+value+"</dd>")) {
					t.Fatal("incorrect duration", label)
				}
			}
			if scenario == "absence" && !bytes.Contains(page, []byte("<dd>Absent</dd>")) {
				t.Fatal("absence must remain explicit")
			}
		})
	}
}

func TestBlockPageSeparatesReportedExpiryFromReview(t *testing.T) {
	for _, test := range []struct{ name, duration, state string }{
		{"finite", "1m45s", "Active"},
		{"last fraction", "under 1s", "Active"},
		{"indefinite", "", "No expiry"},
		{"absent", "", "Not applicable"},
		{"expired", "", "Unverified"},
		{"unknown", "", "Unverified"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			switch test.name {
			case "last fraction":
				r.Control.EffectExpiresAt.Value = at.Add(time.Nanosecond).Format(time.RFC3339Nano)
			case "indefinite", "absent":
				if test.name == "absent" {
					r.Control.State.Value = "absent"
				}
				r.Control.EffectExpiresAt = v5.Field{State: v5.NotApplicable}
			case "expired":
				r.Control.EffectExpiresAt.Value = at.Format(time.RFC3339Nano)
			case "unknown":
				r.Control.EffectExpiresAt = v5.Field{State: v5.Missing}
			}
			pins, err := r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			a.Grant.Selection.Pins = pins
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) { return a, at, nil })
			if err != nil || !bytes.Contains(page, []byte("<dd>"+test.state+"</dd>")) {
				t.Fatal("wrong control state", err)
			}
			const label = "<dt>Until reported block expiry</dt>"
			if bytes.Contains(page, []byte(label)) != (test.duration != "") {
				t.Fatal("incorrect expiry disclosure")
			}
			if test.duration != "" && (!bytes.Contains(page, []byte(label+"<dd>"+test.duration+"</dd>")) ||
				!bytes.Contains(page, []byte("<time>"+r.Control.EffectExpiresAt.Value+"</time>"))) {
				t.Fatal("missing relative or absolute expiry")
			}
			if test.name == "finite" && !bytes.Contains(page, []byte("Review left at assessment</dt><dd>30s")) {
				t.Fatal("viewer deadline inherited the control lifetime")
			}
		})
	}
}

func TestBlockPageRequiresFreshCheckAtAttemptDeadline(t *testing.T) {
	for _, test := range []struct{ scenario, state, advice string }{
		{"upcoming", "Active", "This observation precedes the attempt deadline."},
		{"active", "Active", "Review ownership and any renewal before cleanup."},
		{"absent", "Absent", "Other owners may still block this address."},
		{"old sample", "Unverified", "Request an observation taken at or after that deadline."},
		{"changed grant", "", ""},
		{"deadline at delivery", "", ""},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			deadline := at.Add(-7 * time.Second)
			switch test.scenario {
			case "upcoming", "deadline at delivery":
				deadline = at.Add(3 * time.Second)
			case "old sample":
				deadline = at.Add(-6 * time.Second)
			case "absent":
				r.Control.State.Value = "absent"
				r.Control.EffectExpiresAt = v5.Field{State: v5.NotApplicable}
				pins, err := r.Pins()
				if err != nil {
					t.Fatal(err)
				}
				a.Grant.Selection.Pins = pins
			}
			a.Grant.Selection.AttemptUntil = deadline.Unix()
			calls := 0
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) {
				calls++
				if calls == 2 {
					switch test.scenario {
					case "deadline at delivery":
						return a, deadline, nil
					case "changed grant":
						a.Grant.Selection.AttemptUntil = 0
					}
				}
				return a, at, nil
			})
			if test.state == "" {
				if err == nil || page != nil || calls != 2 {
					t.Fatal("released a superseded page")
				}
				return
			}
			if err != nil || !bytes.Contains(page, []byte("<dd>"+test.state+"</dd>")) ||
				!bytes.Contains(page, []byte("<dd>verified</dd>")) || !bytes.Contains(page, []byte(test.advice)) {
				t.Fatal("missing owner-specific guidance", err)
			}
			if bytes.Contains(page, []byte("Attempt deadline</strong> <time>"+deadline.Format(time.RFC3339))) != (test.state != "Unverified") ||
				bytes.Contains(page, []byte("The attempt reaches its deadline.")) != (test.scenario == "upcoming") ||
				bytes.Contains(page, []byte(r.Control.Scope.OwnerID)) {
				t.Fatal("incorrect deadline disclosure")
			}
		})
	}
}

func TestBlockPageComparesExpiryWithoutExtendingReview(t *testing.T) {
	for _, spec := range []struct{ scenario, guidance string }{
		{"earlier", "Reported expiry precedes the attempt deadline."},
		{"later", "Reported expiry follows the attempt deadline."},
		{"equal", "Reported expiry matches the attempt deadline."},
		{"indefinite", "No control expiry for this timed attempt."},
		{"absence", "Absence applies only to this owner."},
		{"no deadline", "No attempt deadline supplied for comparison."},
		{"unknown", ""},
		{"stale", ""},
	} {
		t.Run(spec.scenario, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			deadline := at.Add(105 * time.Second)
			a.Grant.Selection.AttemptUntil = deadline.Unix()
			switch spec.scenario {
			case "earlier":
				r.Control.EffectExpiresAt.Value = deadline.Add(-time.Nanosecond).Format(time.RFC3339Nano)
			case "later":
				r.Control.EffectExpiresAt.Value = deadline.Add(time.Nanosecond).Format(time.RFC3339Nano)
			case "indefinite", "absence":
				r.Control.EffectExpiresAt = v5.Field{State: v5.NotApplicable}
				if spec.scenario == "absence" {
					r.Control.State.Value = "absent"
				}
			case "no deadline":
				a.Grant.Selection.AttemptUntil = 0
			case "unknown":
				r.Control.EffectExpiresAt = v5.Field{State: v5.Missing}
			case "stale":
				a.Grant.Selection.MaxAge = 7 * time.Second
			}
			pins, err := r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			a.Grant.Selection.Pins = pins
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) { return a, at, nil })
			if err != nil || !bytes.Contains(page, []byte("<dd>verified</dd>")) ||
				!bytes.Contains(page, []byte("Review ends by <time>"+a.Grant.ValidUntil.Format(time.RFC3339))) ||
				bytes.Contains(page, []byte("<h3>Expiry comparison</h3>")) != (spec.guidance != "") ||
				!bytes.Contains(page, []byte(spec.guidance)) ||
				bytes.Contains(page, []byte("<dd>Unverified</dd>")) != (spec.guidance == "") {
				t.Fatal("incorrect comparison or review boundary", err)
			}
			calls := 0
			page, err = RenderBlock(r, func() (BlockAccess, time.Time, error) {
				calls++
				if calls == 2 {
					a.Grant.ReadControl = false
				}
				return a, at, nil
			})
			if err == nil || page != nil || calls != 2 {
				t.Fatal("comparison survived withdrawn control access")
			}
		})
	}
}

func TestBlockPageShowsExpiryDifferenceOnlyWithBothDeadlines(t *testing.T) {
	const label = "<strong>Difference from attempt deadline</strong> "
	for _, test := range []struct {
		name, difference string
	}{
		{"early", "under 1s earlier"}, {"aligned", "0s"}, {"later", "59s later"},
		{"no deadline", ""}, {"absent", ""}, {"indefinite", ""}, {"stale", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			deadline := at.Add(105 * time.Second)
			a.Grant.Selection.AttemptUntil = deadline.Unix()
			switch test.name {
			case "early":
				r.Control.EffectExpiresAt.Value = deadline.Add(-time.Nanosecond).Format(time.RFC3339Nano)
			case "later":
				r.Control.EffectExpiresAt.Value = deadline.Add(time.Minute - time.Nanosecond).Format(time.RFC3339Nano)
			case "no deadline":
				a.Grant.Selection.AttemptUntil = 0
			case "absent", "indefinite":
				r.Control.EffectExpiresAt = v5.Field{State: v5.NotApplicable}
				if test.name == "absent" {
					r.Control.State.Value = "absent"
				}
			case "stale":
				a.Grant.Selection.MaxAge = 7 * time.Second
			}
			pins, err := r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			a.Grant.Selection.Pins = pins
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) { return a, at, nil })
			if err != nil || bytes.Contains(page, []byte(label)) != (test.difference != "") ||
				test.difference != "" && (!bytes.Contains(page, []byte(label+test.difference+"</p>")) ||
					!bytes.Contains(page, []byte("Review left at assessment</dt><dd>30s")) ||
					!bytes.Contains(page, []byte(r.Control.EffectExpiresAt.Value))) {
				t.Fatal("incorrect difference or changed review window", err)
			}
			calls := 0
			page, err = RenderBlock(r, func() (BlockAccess, time.Time, error) {
				calls++
				a.Grant.ReadControl = calls == 1
				return a, at, nil
			})
			if err == nil || page != nil || calls != 2 {
				t.Fatal("comparison survived access loss")
			}
		})
	}
}
