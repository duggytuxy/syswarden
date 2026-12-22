package v5

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// SyntheticFleetInputs provides a selection to the external renderer test only.
func SyntheticFleetInputs(t testing.TB, withhold bool) (FleetStateView, time.Time, []FleetNodeRateReport, FleetRateGrant) {
	t.Helper()
	f := syntheticRateFleet(t, 24)
	view, err := f.Select("internal")
	if err != nil {
		t.Fatal(err)
	}
	ref, now, reports, members := fleetProjectionInputs(t, view)
	if len(members) != 12 {
		t.Fatal("wrong selection")
	}
	for i := range reports {
		selected := slices.Clone(members)
		var assessments []NodeRateAssessment
		for j := range selected {
			outcome := "matched"
			switch {
			case i == 1 && j == 9:
				continue
			case i == 1 && j == 10:
				outcome = "stale"
			case i == 1 && j == 11:
				outcome = "other"
			case i == 2 && j >= 10:
				selected[j].Exclusion = RateReference{"reviewed.eligibility", strings.Repeat("a", 64)}
				continue
			case i == 2 && j == 9:
				outcome = "other"
			}
			assessments = append(assessments, nodeRateAssessmentFixture(t, reports[i].Basis, selected[j], outcome))
		}
		reports[i] = fleetProjectionInput(t, reports[i].Basis, selected, assessments)
	}
	if withhold {
		reports[2].Snapshot.MinimumEligible = "11"
		reports[2].ReadContext = nodeRateReportReadContext(t, reports[2].Snapshot)
		reports[2].ReadContext.Now = now
	}
	grant := ratePanelGrant(ref, now, reports)
	slices.Reverse(reports)
	return view, now, reports, grant
}
