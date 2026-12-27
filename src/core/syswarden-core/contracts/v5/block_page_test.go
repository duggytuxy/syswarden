package v5

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBlockPageRequiresOneCurrentInvestigation(t *testing.T) {
	r, s, now := blockFixture(t)
	read := func(raw []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return bytes.TrimSuffix(raw, []byte("\n"))
	}
	frame := read(os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json"))
	g := BlockDisclosure{Selection: s, InvestigationSHA256: sha256.Sum256(frame), Scope: strings.Repeat("a", 64), Revision: 7,
		ValidFrom: now, ValidUntil: now.Add(30 * time.Second), ReadAddress: true, ReadReason: true, ReadControl: true}
	collected, expiry := now.Add(-8*time.Second), now.Add(50*time.Second)
	project := func(raw []byte) ([]byte, error) { return ProjectBlockPage(r, g, raw, now, collected, expiry) }
	if got, err := project(frame); err != nil || !bytes.Equal(got, read(os.ReadFile("../../../../../testdata/contracts/v5-block-page.json"))) {
		t.Fatal("wire mismatch", err)
	}
	for _, change := range []func(*Investigation){
		func(f *Investigation) { f.Rows = append(f.Rows, f.Rows[0]) },
		func(f *Investigation) { f.Revision++ },
		func(f *Investigation) { f.Rows[0].Collected++ },
		func(f *Investigation) { f.Rows[0].Epoch = "other" },
		func(f *Investigation) { f.Rows[0].Until++ },
		func(f *Investigation) { f.Rows[0].Clock = "unknown" },
		func(f *Investigation) { f.Rows[0].Head = strings.Repeat("0", 64) },
		func(f *Investigation) { f.Rows[0].Attempt = "other" },
		func(f *Investigation) { f.Rows[0].History = "pending" },
	} {
		var f Investigation
		if json.Unmarshal(frame, &f) != nil {
			t.Fatal("decode")
		}
		change(&f)
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		g.InvestigationSHA256 = sha256.Sum256(raw)
		if got, err := project(raw); err == nil || got != nil {
			t.Fatal("misbound page")
		}
	}
	g.InvestigationSHA256 = sha256.Sum256(frame)
	if got, err := project(append(bytes.Clone(frame), ' ')); err == nil || got != nil {
		t.Fatal("accepted changed parent")
	}
}

func TestBlockDeliveryComparesVerifiedExpiry(t *testing.T) {
	r, selection, now := blockFixture(t)
	want, err := os.ReadFile("../../../../../testdata/contracts/v5-block-comparison.json")
	if err != nil {
		t.Fatal(err)
	}
	var page blockPage
	if err := json.Unmarshal(want, &page); err != nil {
		t.Fatal(err)
	}
	frame := page.Investigation
	g := BlockDisclosure{Selection: selection, InvestigationSHA256: sha256.Sum256(frame), Scope: strings.Repeat("a", 64),
		Revision: 7, ValidFrom: now, ValidUntil: now.Add(30 * time.Second),
		ReadAddress: true, ReadReason: true, ReadControl: true, CompareExpiry: true}
	collected, end := now.Add(-8*time.Second), now.Add(50*time.Second)
	deliver := func() (BlockDelivery, error) {
		return ProjectBlockDelivery(r, g, frame, now, collected, end)
	}
	paired, err := deliver()
	if err != nil || !bytes.Equal(append(paired.Page, '\n'), want) {
		t.Fatal("paired v2 fixture mismatch", err)
	}
	g.CompareExpiry = false
	legacy, err := deliver()
	if err != nil || bytes.Equal(legacy.Grant, paired.Grant) || bytes.Contains(legacy.Page, []byte("ExpiryRelation")) {
		t.Fatal("comparison not bound to the private grant", err)
	}
	g.CompareExpiry = true
	deadline := now.Add(100 * time.Second)
	for _, relation := range []string{"earlier", "later", "no_expiry", "absent", "unknown"} {
		switch relation {
		case "earlier":
			r.Control.EffectExpiresAt.Value = deadline.Add(-time.Nanosecond).Format(time.RFC3339Nano)
		case "later":
			r.Control.EffectExpiresAt.Value = deadline.Add(time.Nanosecond).Format(time.RFC3339Nano)
		case "no_expiry", "absent":
			r.Control.EffectExpiresAt = Field{State: NotApplicable}
			if relation == "absent" {
				r.Control.State.Value = "absent"
			}
		case "unknown":
			r.Control.State.Value = "effective"
			r.Control.EffectExpiresAt = Field{State: Missing}
		}
		g.Selection.Pins, err = r.Pins()
		if err != nil {
			t.Fatal(err)
		}
		got, err := deliver()
		if relation == "unknown" {
			if err != ErrBlockReview || got.Page != nil || got.Grant != nil {
				t.Fatal("missing expiry became an indefinite control")
			}
			continue
		}
		if err != nil || got.Until != paired.Until || !bytes.Contains(got.Page, []byte(`"ExpiryRelation":"`+relation+`"`)) {
			t.Fatal("incorrect expiry comparison or changed review lifetime", relation, err)
		}
	}
}

func TestBlockDeliveryRequiresOutcomeTimeDisclosure(t *testing.T) {
	r, selection, now := blockFixture(t)
	want, err := os.ReadFile("../../../../../testdata/contracts/v5-block-timing.json")
	if err != nil {
		t.Fatal(err)
	}
	var page blockPage
	if err := json.Unmarshal(want, &page); err != nil {
		t.Fatal(err)
	}
	frame := page.Investigation
	g := BlockDisclosure{Selection: selection, InvestigationSHA256: sha256.Sum256(frame), Scope: strings.Repeat("a", 64),
		Revision: 7, ValidFrom: now, ValidUntil: now.Add(30 * time.Second),
		ReadAddress: true, ReadReason: true, ReadControl: true, CompareExpiry: true, ReadOutcomeTime: true}
	deliver := func() (BlockDelivery, error) {
		return ProjectBlockDelivery(r, g, frame, now, now.Add(-8*time.Second), now.Add(50*time.Second))
	}
	current, err := deliver()
	if err != nil || !bytes.Equal(append(current.Page, '\n'), want) {
		t.Fatal("paired v3 fixture mismatch", err)
	}
	g.ReadOutcomeTime = false
	for _, compare := range []bool{false, true} {
		g.CompareExpiry = compare
		prior, err := deliver()
		if err != nil || bytes.Contains(prior.Page, []byte("RecordedAt")) || bytes.Equal(prior.Grant, current.Grant) || prior.Until != current.Until {
			t.Fatal("legacy disclosure changed outcome access or lifetime", err)
		}
	}
	g.ReadOutcomeTime, g.CompareExpiry = true, false
	if g.ValidateForRead(now) != ErrBlockReview {
		t.Fatal("accepted incomplete v3 disclosure before lookup")
	}
	g.CompareExpiry = true
	observed, err := time.Parse(time.RFC3339Nano, r.Control.ObservedAt.Value)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		r.Outcome.RecordedAt = observed.Add(offset).Format(time.RFC3339Nano)
		g.Selection.Pins, err = r.Pins()
		if err != nil {
			t.Fatal(err)
		}
		got, err := deliver()
		if offset > 0 {
			if err != ErrBlockReview || got.Page != nil || got.Grant != nil {
				t.Fatal("measurement preceded the recorded outcome")
			}
		} else if err != nil || !bytes.Contains(got.Page, []byte(`"RecordedAt":"`+r.Outcome.RecordedAt+`"`)) ||
			bytes.Equal(got.Grant, current.Grant) || got.Until != current.Until {
			t.Fatal("lost the precise outcome time or changed the review window", err)
		}
	}
}

func TestBlockDeliveryBindsGrantToApprovedPage(t *testing.T) {
	r, s, now := blockFixture(t)
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json")
	if err != nil {
		t.Fatal(err)
	}
	frame := bytes.TrimSpace(raw)
	g := BlockDisclosure{Selection: s, InvestigationSHA256: sha256.Sum256(frame), Scope: strings.Repeat("a", 64), Revision: 7,
		ValidFrom: now, ValidUntil: now.Add(30 * time.Second), ReadAddress: true, ReadReason: true, ReadControl: true}
	deliver := func() (BlockDelivery, error) {
		return ProjectBlockDelivery(r, g, frame, now, now.Add(-8*time.Second), now.Add(50*time.Second))
	}
	pair, err := deliver()
	if err != nil || pair.Until != g.ValidUntil.Unix() {
		t.Fatal("delivery interval", err)
	}
	const expected = `{"Schema":"syswarden.block-page-grant.v1","Scope":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Selection":"5bef77583c4ca0d37cb595e98561576c0f63fa839cf272967112c72899086bb5","Revision":7,"SHA256":"d0649eab1a8ff53e61aae951a041aba555976e48ed1b0d3884e598eb30cf9623"}`
	if string(pair.Grant) != expected {
		t.Fatal("terminal grant differs from the independent consumer fixture")
	}
	if wire, err := json.Marshal(pair); err != nil || string(wire) != "{}" {
		t.Fatal("delivery escaped via JSON")
	}
	g.ValidUntil = now.Add(12*time.Second + time.Millisecond)
	shorter, err := deliver()
	if err != nil || shorter.Until != now.Unix()+12 || bytes.Equal(shorter.Grant, pair.Grant) || bytes.Equal(shorter.Page, pair.Page) {
		t.Fatal("shortened approval did not change both documents", err)
	}
	g.ReadControl = false
	if denied, err := deliver(); err == nil || denied.Page != nil || denied.Grant != nil || denied.Until != 0 {
		t.Fatal("partial release")
	}
}

func TestBlockDeliveryRequiresContemporaneousHistory(t *testing.T) {
	r, s, now := blockFixture(t)
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json")
	if err != nil {
		t.Fatal(err)
	}
	frame := bytes.TrimSpace(raw)
	var parent Investigation
	if err := json.Unmarshal(frame, &parent); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(parent.At, 0).UTC()
	// The separate verifier supplied a newer post-attempt observation.
	r.Control.ObservedAt.Value = at.Add(2 * time.Second).Format(time.RFC3339Nano)
	r.Control.CollectedAt = at.Add(3 * time.Second).Format(time.RFC3339Nano)
	for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond, time.Second} {
		r.Outcome.RecordedAt = at.Add(delta).Format(time.RFC3339Nano)
		s.Pins, err = r.Pins()
		if err != nil {
			t.Fatal(err)
		}
		g := BlockDisclosure{Selection: s, InvestigationSHA256: sha256.Sum256(frame), Scope: parent.Scope, Revision: parent.Revision,
			ValidFrom: now, ValidUntil: now.Add(30 * time.Second), ReadAddress: true, ReadReason: true, ReadControl: true}
		if _, err := ProjectBlockDetail(r, g, now); err != nil {
			t.Fatal("standalone observation should be current", err)
		}
		got, err := ProjectBlockDelivery(r, g, frame, now, now.Add(-8*time.Second), now.Add(50*time.Second))
		if delta <= 0 {
			if err != nil || len(got.Grant) == 0 || len(got.Page) == 0 {
				t.Fatal("valid prior outcome rejected", err)
			}
		} else if err == nil || got.Page != nil || got.Grant != nil || got.Until != 0 {
			t.Fatal("future outcome inserted into historical investigation")
		}
	}
}

func TestBlockReportCollectionWithinCurrentSecond(t *testing.T) {
	_, s, now := blockFixture(t)
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json")
	if err != nil {
		t.Fatal(err)
	}
	var parent Investigation
	if err := json.Unmarshal(raw, &parent); err != nil {
		t.Fatal(err)
	}
	parent.At = now.Unix()
	parent.Rows[0].Collected = parent.At
	frame, err := json.Marshal(parent)
	if err != nil {
		t.Fatal(err)
	}
	g := BlockDisclosure{Selection: s, InvestigationSHA256: sha256.Sum256(frame), Scope: parent.Scope, Revision: parent.Revision,
		ValidFrom: now, ValidUntil: now.Add(30 * time.Second), ReadAddress: true, ReadReason: true, ReadControl: true}
	expiry := time.Unix(parent.Rows[0].Until, 0)
	collected := now.Add(time.Nanosecond)
	if g.CheckInvestigation(frame, now, collected, expiry) == nil {
		t.Fatal("accepted a future collection within the same second")
	}
	if err := g.CheckInvestigation(frame, collected, collected, expiry); err != nil {
		t.Fatal("current subsecond collection refused", err)
	}
}

func TestBlockExpiryRequiresElapsedAttemptDeadline(t *testing.T) {
	r, selection, now := blockFixture(t)
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json")
	if err != nil {
		t.Fatal(err)
	}
	var f Investigation
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	f.Rows[0].History, r.Outcome.State = "expired", "expired"
	collected, until := now.Add(-8*time.Second), now.Add(50*time.Second)
	deadline := now.Add(-15 * time.Second)
	for _, test := range []struct {
		name            string
		effect          int64
		offset          time.Duration
		lookup, deliver bool
	}{
		{"missing deadline", 0, 0, false, false},
		{"later deadline", f.At + 1, 0, false, false},
		{"early outcome", deadline.Unix(), -time.Nanosecond, true, false},
		{"exact deadline", deadline.Unix(), 0, true, true},
		{"later outcome", deadline.Unix(), time.Nanosecond, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.Rows[0].EffectUntil = test.effect
			frame, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			r.Outcome.RecordedAt = deadline.Add(test.offset).UTC().Format(time.RFC3339Nano)
			selection.Pins, err = r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			g := BlockDisclosure{Selection: selection, InvestigationSHA256: sha256.Sum256(frame), Scope: f.Scope, Revision: f.Revision,
				ValidFrom: now, ValidUntil: now.Add(30 * time.Second), ReadAddress: true, ReadReason: true, ReadControl: true}
			if (g.CheckInvestigation(frame, now, collected, until) == nil) != test.lookup {
				t.Fatal("wrong pre-lookup decision")
			}
			got, err := ProjectBlockDelivery(r, g, frame, now, collected, until)
			if test.deliver {
				if err != nil || len(got.Grant) == 0 || !bytes.Contains(got.Page, []byte(`"State":"effective"`)) {
					t.Fatal("lost the independent measurement after expiry", err)
				}
			} else if err != ErrBlockReview || got.Page != nil || got.Grant != nil || got.Until != 0 {
				t.Fatal("released a premature expiry", err)
			}
		})
	}
}
