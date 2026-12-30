package integrity

import (
	"slices"

	"syswarden-core/observation"
)

// RestartScans is a private review of one signed restart publication.
// It carries earlier warnings from the same replacement generation but
// confers no authority to restart, sign, publish or advance custody.
type RestartScans struct {
	history ScanHistory
	reports []ScanReport
	prior   observation.FileGaps
}

// VerifyRestart checks every local receipt against the next signed
// publication after an independently verified replacement history. Supply
// the exact approval and fresh checkpoint trust. Leave Comparisons nil.
// A signing key rotation requires a full retained history review instead.
func (h ScanHistory) VerifyRestart(previous ReplacementAudit, next AuditPublication) (RestartScans, error) {
	count := len(previous.replacement.Scans)
	if count == 0 || len(h.scans) == 0 || len(h.scans) > MaxAuditScans-count || next.Comparisons != nil ||
		previous.restart.head != next.Approval.Expected || next.Trust.Source.Anchor != previous.boundaries[2] ||
		!separateAuditKeys(next) || fingerprint(next.Trust.Source.Authority.PublicKey) != previous.journalKeySHA256 {
		return RestartScans{}, ErrAudit
	}
	entries, err := next.entries()
	if err != nil {
		return RestartScans{}, err
	}
	reports, err := h.verifyScans(next.Approval, previous.restart, entries, next.Trust.ExpectedNext.Cursor)
	if err != nil {
		return RestartScans{}, err
	}
	return RestartScans{history: h, reports: reports, prior: previous.replacement.gaps()}, nil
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
	return r.history.fileCoverage(inputs, r.prior)
}
