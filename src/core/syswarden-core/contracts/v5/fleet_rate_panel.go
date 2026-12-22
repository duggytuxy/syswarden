package v5

import (
	"errors"
	"time"
)

// FleetRateGrant is a trusted caller's current decision for one read. Resolve
// the subject, scope and permissions outside this component on every request.
// Never populate a grant from browser input or the submitted reports.
type FleetRateGrant struct {
	Scope, Policy, Selection          RateReference
	Reporting, Protection, Conformity RateReference
	ReadRates, ReadBreakdown          bool
	ReadAt, ExpiresAt                 time.Time
	MaxMeasurementAge                 time.Duration
}

// FleetRateCard contains no identity, inventory, report reference or digest.
// An unavailable percentage has no outcome counts, even when they could be
// reconstructed from the population. Eligibility is separately authorized.
type FleetRateCard struct {
	Matched, Eligible, Excluded, Minimum string
	OtherCount, UnknownCount, StaleCount string
	Rate, Other, Unknown, Stale          Field
}

// FleetRatePanel is a historical read, never a cache entry or a live verdict.
type FleetRatePanel struct {
	Group, MeasuredAt, ReadAt         string
	Reporting, Protection, Conformity FleetRateCard
}

var ErrFleetRatePanel = errors.New("fleet rate panel unavailable")

// ReadFleetRatePanel binds three exact reports to the current grant and
// selection before exposing even a denominator. The measurement age limit
// applies independently of the generation and expiry times of each report.
func ReadFleetRatePanel(view FleetStateView, now time.Time, reports []FleetNodeRateReport, grant FleetRateGrant) (FleetRatePanel, error) {
	if !grant.ReadRates || !grant.ReadBreakdown || !grant.ReadAt.Equal(now) ||
		!now.Before(grant.ExpiresAt) || !timestamp(grant.ExpiresAt.UTC().Format(time.RFC3339Nano)) ||
		grant.MaxMeasurementAge <= 0 || grant.MaxMeasurementAge > MaxSnapshotLifetime ||
		!view.InScope(grant.Scope) || view.binding.Context.Exposure.Policy != grant.Policy {
		return FleetRatePanel{}, ErrFleetRatePanel
	}
	age := now.Sub(view.AssessedAt())
	if age < 0 || age >= grant.MaxMeasurementAge {
		return FleetRatePanel{}, ErrFleetRatePanel
	}
	p, err := ProjectFleetNodeRates(view, grant.Selection, now, reports)
	if err != nil || p.ReportingCoverage.Report != grant.Reporting ||
		p.VerifiedProtectionCoverage.Report != grant.Protection || p.PolicyConformity.Report != grant.Conformity {
		return FleetRatePanel{}, ErrFleetRatePanel
	}
	return FleetRatePanel{
		Group: view.Group(), MeasuredAt: p.Window.Start, ReadAt: p.ReadAt,
		Reporting: rateCard(p.ReportingCoverage), Protection: rateCard(p.VerifiedProtectionCoverage),
		Conformity: rateCard(p.PolicyConformity),
	}, nil
}

func rateCard(p NodeRateProjection) FleetRateCard {
	card := FleetRateCard{Eligible: p.Counts.Eligible, Excluded: p.Counts.Excluded, Minimum: p.MinimumEligible,
		Rate: p.Percentages.Matched, Other: p.Percentages.Other, Unknown: p.Percentages.Unknown, Stale: p.Percentages.Stale}
	if card.Rate.Value != "" {
		card.Matched = p.Counts.Matched
		card.OtherCount, card.UnknownCount, card.StaleCount = p.Counts.Other, p.Counts.Unknown, p.Counts.Stale
	}
	return card
}
