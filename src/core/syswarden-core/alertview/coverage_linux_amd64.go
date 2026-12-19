package alertview

import (
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/observation"
	"syswarden-core/peerread"
)

// CoverageReport belongs to an independent, trusted assessment for the
// selected collector snapshot. The snapshot alone does not authenticate
// these fields. The resolver must establish origin, epoch, capture time
// and revocation separately. For a missing report set only Identity and Missing.
type CoverageReport struct {
	Identity   v5.NodeIdentity        `json:"-"`
	Missing    bool                   `json:"-"`
	Snapshot   v5.NodeStateSelection  `json:"-"`
	CapturedAt time.Time              `json:"-"`
	ValidUntil time.Time              `json:"-"`
	Assessment observation.Assessment `json:"-"`
}

// CoverageGrant authorizes the aggregate for the exact ordered population.
// Protect the inputs as private records. Revoke the grant when an assessment,
// its scope or the viewer's rights change. A page grant alone is insufficient.
type CoverageGrant struct {
	TriageGrant   `json:"-"`
	AllowCoverage bool             `json:"-"`
	Reports       []CoverageReport `json:"-"`
}

// ReadCoverageTriage retains all v1 event and peer checks. Resolve the
// assessments under the same lease as the grant on both sides of the read.
// No report is fetched here and no diagnostic is run by the viewer.
func ReadCoverageTriage(reader *peerread.Reader, rows []peerread.Row, current func() (CoverageGrant, error), fleet v5.FleetStateView, inputs []Input) ([]byte, error) {
	if current == nil {
		return nil, ErrUnavailable
	}
	var reports, latest []CoverageReport
	resolve := func() (TriageGrant, error) {
		grant, err := current()
		if err != nil || !grant.AllowCoverage || len(grant.Reports) != len(rows) {
			return TriageGrant{}, ErrUnavailable
		}
		if reports == nil {
			reports = slices.Clone(grant.Reports)
		} else if !slices.Equal(grant.Reports, reports) {
			return TriageGrant{}, ErrUnavailable
		}
		latest = grant.Reports
		return grant.TriageGrant, nil
	}
	raw, err := readTriage(reader, rows, resolve, fleet, inputs, func(frame v5.Triage, checked []peerread.Row, now time.Time) ([]byte, error) {
		return encodeCoverage(frame, checked, reports, fleet.AssessedAt(), now)
	})
	// The final peer authorization and clock lookups run after resolve.
	// A provider reusing its storage must still hold the same assessment.
	if !slices.Equal(reports, latest) {
		return nil, ErrUnavailable
	}
	return raw, err
}

// A current transport report can carry an older agent observation. Bound
// that observation independently, even if the assessment was captured later.
func coverageObservationUntil(entry v5.NodeStateInventoryEntry, collected time.Time) time.Time {
	if entry.ObservedAt.State != v5.Present || entry.ClockQuality.State != v5.Present ||
		entry.ClockQuality.Reported.Value != "synchronized" {
		return time.Time{}
	}
	observed, err := time.Parse(time.RFC3339Nano, entry.ObservedAt.Reported.Value)
	if err != nil || observed.After(collected) {
		return time.Time{}
	}
	return observed.Add(peerread.MaxAge)
}

func encodeCoverage(frame v5.Triage, rows []peerread.Row, reports []CoverageReport, assessed, now time.Time) ([]byte, error) {
	var counts v5.TriageCoverage
	if len(rows) != frame.Peers || len(reports) != len(rows) {
		return nil, ErrInvalidView
	}
	for i, row := range rows {
		entry, ok := row.Entry()
		report := reports[i]
		if !ok || report.Identity != entry.Identity {
			return nil, ErrInvalidView
		}
		// The authorized cutoff applies to collector reports even when the
		// assessment itself is absent. A disconnected peer may have no report.
		var collected time.Time
		if entry.CollectedAt != "" {
			var err error
			collected, err = time.Parse(time.RFC3339Nano, entry.CollectedAt)
			if err != nil || collected.After(assessed) {
				return nil, ErrInvalidView
			}
		}
		if report.Missing {
			if report != (CoverageReport{Identity: entry.Identity, Missing: true}) {
				return nil, ErrInvalidView
			}
			counts.Missing++
			continue
		}
		// Match the exact collector document, including its cryptographic
		// digest. No timestamp supplied by the diagnostic can refresh a peer.
		start, end := report.CapturedAt.UTC(), report.ValidUntil.UTC()
		disposition, native, valid := report.Assessment.Coverage()
		if collected.IsZero() || !valid || report.Snapshot != entry.Selection || entry.Selection.SHA256 == "" ||
			start.Year() < 1970 || end.Year() > 9999 || start.After(collected) ||
			!collected.Before(end) || end.Sub(start) > peerread.MaxAge {
			return nil, ErrInvalidView
		}
		observedUntil := coverageObservationUntil(entry, collected)
		if row.Cached() || entry.ReportState != v5.Present || entry.CurrentReachability != "reachable" ||
			!now.Before(row.CurrentUntil()) || !now.Before(end) || !now.Before(observedUntil) {
			counts.Missing++
			continue
		}
		// An included assessment can only shorten the page lifetime. If even
		// the current second cannot be represented, withhold the entire page.
		frame.Until = min(frame.Until, end.Unix(), observedUntil.Unix())
		switch disposition {
		case observation.Deferred:
			counts.Deferred++
		case observation.NotRequested:
			counts.NotRequested++
		default:
			return nil, ErrInvalidView
		}
		countSource(&counts.Logs, native.Logs)
		countSource(&counts.Audit, native.Audit)
		countSource(&counts.Notifications, native.Notifications)
		countSource(&counts.Reconciliation, native.Reconciliation)
		countSource(&counts.Filtering, native.Filtering)
	}
	frame.Schema = v5.CoverageTriageSchema
	return v5.EncodeCoverageTriage(v5.CoverageTriage{Triage: frame, Coverage: counts})
}

func countSource(counts *v5.SourceCounts, state observation.NativeState) {
	switch state {
	case observation.NativeObserved:
		counts.Observed++
	case observation.NativeDegraded:
		counts.Degraded++
	case observation.NativeUnavailable:
		counts.Unavailable++
	default:
		counts.Unknown++
	}
}
