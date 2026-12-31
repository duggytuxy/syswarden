package integrity

import (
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
// authority. The private boundaries are used only to match assessments.
type ReplacementAudit struct {
	previous, replacement GenerationReport
	boundaries            [3]contracts.JournalCheckpointAnchor
	publications          []publicationCoverage
	restart               AuditPosition
	journalKeySHA256      string
}

// Preserve each publication's warnings separately from the generation
// totals. Read-only projections cannot erase them by editing a report.
type publicationCoverage struct {
	end  contracts.JournalCheckpointAnchor
	gaps observation.FileGaps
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
	after, latest, err := replacement.verify(floor)
	if err != nil {
		return ReplacementAudit{}, err
	}
	return ReplacementAudit{
		previous: before, replacement: after,
		journalKeySHA256: fingerprint(replacement.Trust.Source.Authority.PublicKey),
		restart:          AuditPosition{head: replacement.Approval.Expected, cursor: replacement.Trust.ExpectedNext.Cursor, notBefore: latest, first: true},
		boundaries:       [3]contracts.JournalCheckpointAnchor{previous.Trust.Source.Anchor, previous.Trust.ExpectedNext, replacement.Trust.ExpectedNext},
		publications: []publicationCoverage{
			{previous.Trust.ExpectedNext, before.gaps()},
			{replacement.Trust.ExpectedNext, after.gaps()},
		},
	}, nil
}

// A rotation may change keys within a role. Do not let a key cross roles
// at the publication boundary, including a witness for an earlier change.
func separateAuditKeys(publications ...AuditPublication) bool {
	roles := make(map[string]string)
	allow := func(key ed25519.PublicKey, role string) bool {
		if len(key) != ed25519.PublicKeySize {
			return false
		}
		if previous, ok := roles[string(key)]; ok {
			return previous == role
		}
		roles[string(key)] = role
		return true
	}
	for i := range publications {
		p := &publications[i]
		if len(p.Comparisons) > MaxAuditScans || !allow(p.Approval.Authority.PublicKey, "operator") ||
			!allow(p.Trust.Source.Authority.PublicKey, "journal") {
			return false
		}
		for _, input := range p.Comparisons {
			if proof := input.Package; proof != nil && !allow(proof.Authority.PublicKey, "package") {
				return false
			}
		}
	}
	return true
}

func (p AuditPublication) verify(floor time.Time) (GenerationReport, time.Time, error) {
	record, trust := p.Approval, p.Trust
	statement, err := VerifyBaseline(record.Document, record.Signature, record.Authority, record.Before, record.Expected)
	if err != nil {
		return GenerationReport{}, time.Time{}, err
	}
	issued, _, _ := statement.times()
	if issued.Before(floor) {
		return GenerationReport{}, time.Time{}, ErrAudit
	}
	entries, err := p.entries()
	if err != nil {
		return GenerationReport{}, time.Time{}, err
	}
	var review auditWindow
	reports, err := review.replay(record, statement, entries, trust.ExpectedNext.Cursor, p.Comparisons)
	if err != nil {
		return GenerationReport{}, time.Time{}, err
	}
	return GenerationReport{
		Generation: record.Expected.Generation, Scans: reports, Drifts: review.drifts, Attributed: review.attributed,
	}, review.last.notBefore, nil
}

func (p AuditPublication) entries() ([]auditEntry, error) {
	trust, window := p.Trust, p.Window
	if trust.MaxBytes > contracts.MaxJournalScanBytes || trust.MaxFrames > contracts.MaxJournalScanFrames {
		return nil, ErrAudit
	}
	scan, next, err := contracts.ReadAuthenticatedJournalSegment(window.Data, window.Checkpoint, window.Signature, trust.Source,
		min(trust.MaxBytes, maxAuditFrames*(32<<10)), min(trust.MaxFrames, maxAuditFrames))
	if err != nil || next != trust.ExpectedNext {
		return nil, ErrAudit
	}
	return decodeAuditGroup(trust.Source.Anchor.Cursor, scan)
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
	return a.CoverageWithFileGaps(r.previous.gaps().Merge(r.replacement.gaps()))
}

func (r GenerationReport) gaps() observation.FileGaps {
	var gaps observation.FileGaps
	for _, scan := range r.Scans {
		gaps = gaps.Merge(scan.gaps())
	}
	return gaps
}

func (scan ScanReport) gaps() observation.FileGaps {
	return observation.FileGaps{
		Stale: scan.Stale, Overflow: scan.Overflow, Invalidated: scan.Invalidated,
		ScanOnly: scan.ScanOnly, Incomplete: !scan.Complete,
	}
}

// PublicationAssessment requires independent authentication of the native
// assessment and both checkpoint anchors for the same interval.
type PublicationAssessment struct {
	Start, End contracts.JournalCheckpointAnchor `json:"-"`
	Assessment observation.Assessment            `json:"-"`
}

// GenerationCoverage describes just one historical generation. Neither
// result by itself describes the combined interval.
type GenerationCoverage struct {
	Generation  uint64                    `json:"-"`
	Disposition observation.Disposition   `json:"-"`
	Native      observation.NativeSources `json:"-"`
}

// CoverageByGeneration preserves different native observations on either
// side of a replacement. A missing or misbound input withholds both rows.
func (r ReplacementAudit) CoverageByGeneration(previous, replacement PublicationAssessment) ([2]GenerationCoverage, bool) {
	var out [2]GenerationCoverage
	reports := [2]GenerationReport{r.previous, r.replacement}
	for i, input := range [2]PublicationAssessment{previous, replacement} {
		report := reports[i]
		if len(report.Scans) == 0 || input.Start != r.boundaries[i] || input.End != r.boundaries[i+1] {
			return [2]GenerationCoverage{}, false
		}
		disposition, native, ok := input.Assessment.CoverageWithFileGaps(report.gaps())
		if !ok {
			return [2]GenerationCoverage{}, false
		}
		out[i] = GenerationCoverage{Generation: report.Generation, Disposition: disposition, Native: native}
	}
	return out, true
}

// CoverageByPublication requires one independently authenticated assessment
// for each verified publication, including every restart. Keep rows in
// order. Repeated generation numbers identify separate scan intervals.
// No row establishes sensor availability or coverage outside its interval.
func (r ReplacementAudit) CoverageByPublication(inputs []PublicationAssessment) ([]GenerationCoverage, bool) {
	if len(r.publications) < 2 || len(inputs) != len(r.publications) {
		return nil, false
	}
	start := r.boundaries[0]
	out := make([]GenerationCoverage, len(inputs))
	for i, span := range r.publications {
		input := inputs[i]
		if input.Start != start || input.End != span.end {
			return nil, false
		}
		disposition, native, ok := input.Assessment.CoverageWithFileGaps(span.gaps)
		if !ok {
			return nil, false
		}
		generation := r.replacement.Generation
		if i == 0 {
			generation = r.previous.Generation
		}
		out[i] = GenerationCoverage{Generation: generation, Disposition: disposition, Native: native}
		start = span.end
	}
	return out, true
}
