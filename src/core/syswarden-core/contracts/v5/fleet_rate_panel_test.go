package v5

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func ratePanelGrant(ref RateReference, now time.Time, inputs []FleetNodeRateReport) FleetRateGrant {
	report := func(i int) RateReference {
		c := inputs[i].ReadContext
		return RateReference{Ref: c.SnapshotID, SHA256: c.SnapshotSHA256}
	}
	return FleetRateGrant{
		Scope: inputs[0].Basis.Scope, Policy: inputs[0].Basis.Policy, Selection: ref,
		Reporting: report(0), Protection: report(1), Conformity: report(2),
		ReadRates: true, ReadBreakdown: true, ReadAt: now, ExpiresAt: now.Add(time.Second),
		MaxMeasurementAge: time.Minute,
	}
}

func TestFleetRatePanelReauthorizesEveryRead(t *testing.T) {
	f := syntheticRateFleet(t, 12)
	view, _ := f.Select("internal")
	ref, now, inputs, _ := fleetProjectionInputs(t, view)
	grant := ratePanelGrant(ref, now, inputs)
	for name, edit := range map[string]func(*FleetRateGrant){
		"rates":                             func(g *FleetRateGrant) { g.ReadRates = false },
		"counts":                            func(g *FleetRateGrant) { g.ReadBreakdown = false },
		"scope":                             func(g *FleetRateGrant) { g.Scope.Ref = "private-input" },
		"policy":                            func(g *FleetRateGrant) { g.Policy.Ref = "other" },
		"selection":                         func(g *FleetRateGrant) { g.Selection.SHA256 = strings.Repeat("a", 64) },
		"report":                            func(g *FleetRateGrant) { g.Reporting.Ref = "other" },
		"protection":                        func(g *FleetRateGrant) { g.Protection = g.Reporting },
		"conformity":                        func(g *FleetRateGrant) { g.Conformity.SHA256 = g.Reporting.SHA256 },
		"earlier read":                      func(g *FleetRateGrant) { g.ReadAt = now.Add(-time.Nanosecond) },
		"expired":                           func(g *FleetRateGrant) { g.ExpiresAt = now },
		"no age":                            func(g *FleetRateGrant) { g.MaxMeasurementAge = 0 },
		"large age":                         func(g *FleetRateGrant) { g.MaxMeasurementAge = MaxSnapshotLifetime + 1 },
		"old measurement with fresh report": func(g *FleetRateGrant) { g.MaxMeasurementAge = now.Sub(view.AssessedAt()) },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadFleetRatePanel(view, now, inputs, grant); err != nil {
				t.Fatal(err)
			}
			g := grant
			edit(&g)
			if result, err := ReadFleetRatePanel(view, now, inputs, g); err != ErrFleetRatePanel || result != (FleetRatePanel{}) {
				t.Fatal("invalid grant returned data or an identifying error")
			}
		})
	}
	other, _ := f.Select("external")
	if result, err := ReadFleetRatePanel(other, now, inputs, grant); err != ErrFleetRatePanel || result != (FleetRatePanel{}) {
		t.Fatal("same-size fleet substitution")
	}
}

func TestFleetRatePanelSeparatesOutcomesAndWithholdsSmallSamples(t *testing.T) {
	f := syntheticRateFleet(t, 12)
	view, _ := f.Select("internal")
	ref, now, inputs, members := fleetProjectionInputs(t, view)
	for i := range inputs {
		var a []NodeRateAssessment
		for j, m := range members {
			outcome := "matched"
			if i == 1 && j == 4 {
				outcome = "stale"
			}
			if i == 1 && j == 5 {
				continue
			}
			a = append(a, nodeRateAssessmentFixture(t, inputs[i].Basis, m, outcome))
		}
		inputs[i] = fleetProjectionInput(t, inputs[i].Basis, members, a)
	}
	inputs[2].Snapshot.MinimumEligible = "7"
	inputs[2].ReadContext = nodeRateReportReadContext(t, inputs[2].Snapshot)
	inputs[2].ReadContext.Now = now
	grant := ratePanelGrant(ref, now, inputs)
	grant.ExpiresAt = now.Add(time.Nanosecond)
	grant.MaxMeasurementAge = now.Sub(view.AssessedAt()) + time.Nanosecond
	slices.Reverse(inputs)
	p, err := ReadFleetRatePanel(view, now, inputs, grant)
	if err != nil {
		t.Fatal(err)
	}
	if p.Group != "internal" || p.ReadAt != now.Format(time.RFC3339Nano) || p.MeasuredAt != inputs[0].Snapshot.Window.Start ||
		p.Reporting.Rate != (Field{Present, "100.00"}) || p.Protection.Rate != (Field{Partial, "66.67"}) ||
		p.Protection.Stale != (Field{Partial, "16.67"}) || p.Protection.Unknown != (Field{Partial, "16.67"}) ||
		p.Protection.Matched != "4" || p.Protection.UnknownCount != "1" || p.Protection.StaleCount != "1" ||
		p.Protection.OtherCount != "0" || p.Conformity.OtherCount != "" || p.Conformity.UnknownCount != "" ||
		p.Conformity.StaleCount != "" || p.Conformity.Eligible != "6" || p.Conformity.Minimum != "7" || p.Conformity.Matched != "" ||
		p.Conformity.Rate != (Field{State: Unavailable}) || p.Conformity.Unknown.Value != "" {
		t.Fatal("incorrect disclosure")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{grant.Selection.Ref, grant.Scope.SHA256, grant.Policy.Ref, grant.Reporting.SHA256,
		inputs[0].Snapshot.CollectorID, members[0].Identity.NodeID} {
		if strings.Contains(string(raw), value) {
			t.Fatal("private reference in panel")
		}
	}
	inputs[2].Snapshot.Counts.Matched = "0"
	if result, err := ReadFleetRatePanel(view, now, inputs, grant); err != ErrFleetRatePanel || result != (FleetRatePanel{}) {
		t.Fatal("partial output after invalid report")
	}
}

func TestFleetRatePanelEmptySelection(t *testing.T) {
	f := syntheticRateFleet(t, 2)
	view, _ := f.Select("needs_classification")
	ref, now, inputs, _ := fleetProjectionInputs(t, view)
	p, err := ReadFleetRatePanel(view, now, inputs, ratePanelGrant(ref, now, inputs))
	if err != nil {
		t.Fatal(err)
	}
	for _, card := range []FleetRateCard{p.Reporting, p.Protection, p.Conformity} {
		if card.Rate != (Field{State: Unavailable}) || card.Eligible != "0" || card.Matched != "" {
			t.Fatal("empty selection implied a measured rate")
		}
	}
}
