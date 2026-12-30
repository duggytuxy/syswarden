package integrity

import (
	"slices"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/observation"
)

// RestartScans is a private review of contiguous signed restart publications.
// It carries earlier warnings from the same replacement generation but
// confers no authority to restart, sign, publish or advance custody.
type RestartScans struct {
	history ScanHistory
	reports []ScanReport
	prior   observation.FileGaps
	anchors []v5.JournalCheckpointAnchor
}

// VerifyRestart checks every local receipt against the next signed
// publication after an independently verified replacement history. Supply
// the exact approval and fresh checkpoint trust. Leave Comparisons nil.
// A signing key rotation requires a full retained history review instead.
func (h ScanHistory) VerifyRestart(previous ReplacementAudit, next AuditPublication) (RestartScans, error) {
	return VerifyRestartSeries(previous, []RestartPublication{{History: h, Publication: next}}, next.Trust.ExpectedNext)
}

// RestartPublication pairs one in-process history with a separately
// authenticated publication. Authorize the complete interval privately.
type RestartPublication struct {
	History     ScanHistory      `json:"-"`
	Publication AuditPublication `json:"-"`
}

// VerifyRestartSeries binds every receipt to a signed publication up to
// an independently supplied end anchor. No receipt or warning escapes
// a rejected series. Key rotation requires full retained history review.
func VerifyRestartSeries(previous ReplacementAudit, series []RestartPublication, end v5.JournalCheckpointAnchor) (RestartScans, error) {
	remaining := MaxAuditScans - len(previous.replacement.Scans)
	if remaining == MaxAuditScans || len(series) == 0 || len(series) > remaining ||
		series[len(series)-1].Publication.Trust.ExpectedNext != end {
		return RestartScans{}, ErrAudit
	}
	anchor, position := previous.boundaries[2], previous.restart
	out := RestartScans{prior: previous.replacement.gaps(), anchors: []v5.JournalCheckpointAnchor{anchor}}
	for i := range series {
		h, next := series[i].History, series[i].Publication
		if len(h.scans) == 0 || len(h.scans) > remaining || next.Comparisons != nil ||
			position.head != next.Approval.Expected || next.Trust.Source.Anchor != anchor ||
			!separateAuditKeys(next) || fingerprint(next.Trust.Source.Authority.PublicKey) != previous.journalKeySHA256 {
			return RestartScans{}, ErrAudit
		}
		entries, err := next.entries()
		if err != nil {
			return RestartScans{}, err
		}
		position.first = true
		anchor = next.Trust.ExpectedNext
		reports, err := h.verifyScans(next.Approval, &position, entries, anchor.Cursor)
		if err != nil {
			return RestartScans{}, err
		}
		remaining -= len(h.scans)
		out.history.scans = append(out.history.scans, h.scans...)
		out.reports = append(out.reports, reports...)
		out.anchors = append(out.anchors, anchor)
	}
	return out, nil
}

// Reports returns the new attempts in sequence order. As with VerifyAudit,
// attribution requires a separate private package witness review.
func (r RestartScans) Reports() []ScanReport {
	return slices.Clone(r.reports)
}

// FileCoverage applies earlier warnings from this generation before the
// first new attempt, then includes further interruptions in receipt order.
// Native states and missing reports remain specific to each new inspection.
func (r RestartScans) FileCoverage(inputs []ScanAssessment) ([]observation.LocalCoverage, bool) {
	return r.history.fileCoverage(inputs, r.prior, nil)
}

// RestartInterval identifies independently observed file interruptions
// before the first attempt of one restart. The caller authenticates the
// interval, including both checkpoint anchors, separately from the scans.
type RestartInterval struct {
	Start, End v5.JournalCheckpointAnchor `json:"-"`
	Before     observation.FileGaps       `json:"-"`
}

// CoverageAcrossRestarts adds independent interruptions at their exact
// restart boundaries. Keep a cursor pair even for a missing assessment.
// Later outages cannot change earlier reports or imply sensor coverage.
func (r RestartScans) CoverageAcrossRestarts(inputs []ScanAssessment, intervals []RestartInterval) ([]observation.LocalCoverage, bool) {
	return coverageRows(r.restartCoverage(inputs, intervals))
}

func (r RestartScans) restartCoverage(inputs []ScanAssessment, intervals []RestartInterval) ([]scanCoverage, bool) {
	if len(r.anchors) < 2 || len(intervals) != len(r.anchors)-1 {
		return nil, false
	}
	gaps := make(map[v5.JournalCursor]observation.FileGaps, len(intervals))
	for i, interval := range intervals {
		if interval.Start != r.anchors[i] || interval.End != r.anchors[i+1] {
			return nil, false
		}
		gaps[interval.Start.Cursor] = interval.Before
	}
	return r.history.coverageHistory(inputs, r.prior, gaps)
}
