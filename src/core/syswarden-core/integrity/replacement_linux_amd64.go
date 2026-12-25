package integrity

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
	"syswarden-core/observation"
)

// AuditPublication supplies one dedicated historical publication. Resolve
// the approval heads, authority, checkpoint anchors and limits independently.
// Keep every input immutable under a private read lease.
type AuditPublication struct {
	Approval    BaselineRecord                 `json:"-"`
	Window      journal.PublishedWindow        `json:"-"`
	Trust       contracts.JournalExportContext `json:"-"`
	Comparisons []AuditComparison              `json:"-"`
}

// GenerationReport counts comparisons with drift, including the subset
// with a verified package witness. Several scans can see the same change.
type GenerationReport struct {
	Generation         uint64       `json:"-"`
	Scans              []ScanReport `json:"-"`
	Drifts, Attributed int          `json:"-"`
}

// ReplacementAudit holds only private reports, without approval or writer
// authority. No input buffers or journal positions are retained for reuse.
type ReplacementAudit struct {
	previous, replacement GenerationReport
}

// VerifyReplacementAudit requires separate permission to review both
// publications and their relationship. A fresh operator signature and
// adjacent protected anchors are required even if all file rows match.
func VerifyReplacementAudit(previous, replacement AuditPublication) (ReplacementAudit, error) {
	if previous.Approval.Expected != replacement.Approval.Before ||
		previous.Trust.ExpectedNext != replacement.Trust.Source.Anchor ||
		!separateAuditKeys(previous, replacement) {
		return ReplacementAudit{}, ErrAudit
	}
	before, floor, err := previous.verify(time.Time{})
	if err != nil {
		return ReplacementAudit{}, err
	}
	after, _, err := replacement.verify(floor)
	if err != nil {
		return ReplacementAudit{}, err
	}
	return ReplacementAudit{previous: before, replacement: after}, nil
}

// A rotation may change keys within a role. Do not let a key cross roles
// at the publication boundary, including a witness for an earlier change.
func separateAuditKeys(previous, replacement AuditPublication) bool {
	publications := [2]*AuditPublication{&previous, &replacement}
	for _, p := range publications {
		if len(p.Comparisons) > MaxAuditScans || len(p.Approval.Authority.PublicKey) != ed25519.PublicKeySize ||
			len(p.Trust.Source.Authority.PublicKey) != ed25519.PublicKeySize {
			return false
		}
	}
	for _, p := range publications {
		operator, signer := p.Approval.Authority.PublicKey, p.Trust.Source.Authority.PublicKey
		for _, other := range publications {
			if bytes.Equal(operator, other.Trust.Source.Authority.PublicKey) {
				return false
			}
			for _, input := range other.Comparisons {
				if proof := input.Package; proof != nil &&
					(bytes.Equal(operator, proof.Authority.PublicKey) || bytes.Equal(signer, proof.Authority.PublicKey)) {
					return false
				}
			}
		}
	}
	return true
}

func (p AuditPublication) verify(floor time.Time) (GenerationReport, time.Time, error) {
	record, trust, window := p.Approval, p.Trust, p.Window
	statement, err := VerifyBaseline(record.Document, record.Signature, record.Authority, record.Before, record.Expected)
	if err != nil {
		return GenerationReport{}, time.Time{}, err
	}
	issued, _, _ := statement.times()
	if issued.Before(floor) || trust.MaxBytes > contracts.MaxJournalScanBytes || trust.MaxFrames > contracts.MaxJournalScanFrames {
		return GenerationReport{}, time.Time{}, ErrAudit
	}
	scan, next, err := contracts.ReadAuthenticatedJournalSegment(window.Data, window.Checkpoint, window.Signature, trust.Source,
		min(trust.MaxBytes, maxAuditFrames*(32<<10)), min(trust.MaxFrames, maxAuditFrames))
	if err != nil || next != trust.ExpectedNext {
		return GenerationReport{}, time.Time{}, ErrAudit
	}
	entries, err := decodeAuditGroup(trust.Source.Anchor.Cursor, scan)
	if err != nil {
		return GenerationReport{}, time.Time{}, err
	}
	var review auditWindow
	reports, err := review.replay(record, statement, entries, next.Cursor, p.Comparisons)
	if err != nil {
		return GenerationReport{}, time.Time{}, err
	}
	return GenerationReport{
		Generation: record.Expected.Generation, Scans: reports, Drifts: review.drifts, Attributed: review.attributed,
	}, review.last.notBefore, nil
}

// Reports returns owned copies in generation order. A failed review has
// no scans in either generation.
func (r ReplacementAudit) Reports() (GenerationReport, GenerationReport) {
	r.previous.Scans = slices.Clone(r.previous.Scans)
	r.replacement.Scans = slices.Clone(r.replacement.Scans)
	return r.previous, r.replacement
}

// FileCoverage can only reduce independently assessed native coverage for
// the same node, epoch and combined interval. No host checks run here.
func (r ReplacementAudit) FileCoverage(a observation.Assessment) (observation.Disposition, observation.NativeSources, bool) {
	if len(r.previous.Scans) == 0 || len(r.replacement.Scans) == 0 {
		return "", observation.NativeSources{}, false
	}
	var gaps observation.FileGaps
	for _, reports := range [][]ScanReport{r.previous.Scans, r.replacement.Scans} {
		for _, scan := range reports {
			gaps = gaps.Merge(observation.FileGaps{
				Stale: scan.Stale, Overflow: scan.Overflow, Invalidated: scan.Invalidated,
				ScanOnly: scan.ScanOnly, Incomplete: !scan.Complete,
			})
		}
	}
	return a.CoverageWithFileGaps(gaps)
}
