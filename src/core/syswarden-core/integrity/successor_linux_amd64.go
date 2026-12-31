package integrity

import (
	"reflect"

	"syswarden-core/journal"
)

// The replacement publication already consumes at least one of the
// generation's scan groups. Every successor must consume at least one more.
// Reject a switched approval or a key reused across roles before reading.
func snapshotHistory(previous, replacement RetainedAudit, successors []RetainedAudit) ([]RetainedAudit, error) {
	if len(successors) >= MaxAuditScans || previous.Approval.Expected != replacement.Approval.Before {
		return nil, ErrAudit
	}
	pinned := append([]RetainedAudit{previous, replacement}, successors...)
	publications := make([]AuditPublication, len(pinned))
	comparisons := 0
	for i, entry := range pinned {
		if i >= 2 && !reflect.DeepEqual(entry.Approval, pinned[1].Approval) {
			return nil, ErrAudit
		}
		if i > 0 {
			if len(entry.Comparisons) > MaxAuditScans-comparisons {
				return nil, ErrAudit
			}
			comparisons += len(entry.Comparisons)
		}
		snapshot, err := entry.snapshot()
		if err != nil {
			return nil, err
		}
		pinned[i] = snapshot
		publications[i] = snapshot.publication()
	}
	if !separateAuditKeys(publications...) {
		return nil, ErrAudit
	}
	return pinned, nil
}

// Keep the replacement generation's comparison and coverage totals
// together across committed restarts. A new publication never carries
// prior coverage forward, even when its first comparison is a match.
func replayHistory(pinned []RetainedAudit, windows []journal.PublishedWindow, timeline *retainedTimeline) (ReplacementAudit, error) {
	first, last := pinned[0].publication(), pinned[1].publication()
	first.Window, last.Window = windows[0], windows[1]
	review, err := VerifyReplacementAudit(first, last)
	if err != nil {
		return ReplacementAudit{}, err
	}
	if timeline != nil {
		timeline.coverage.recorded = review.replacement.gaps()
		timeline.coverage.schedule.floor = review.restart.notBefore
	}
	for i, entry := range pinned[2:] {
		p := entry.publication()
		p.Window = windows[i+2]
		if p.Trust.Source.Anchor != review.boundaries[2] {
			return ReplacementAudit{}, ErrAudit
		}
		entries, err := p.entries()
		if err != nil {
			return ReplacementAudit{}, err
		}
		scan := auditWindow{timeline: timeline}
		if timeline != nil {
			interval := timeline.intervals[i]
			if interval.Start != p.Trust.Source.Anchor || interval.End != p.Trust.ExpectedNext {
				return ReplacementAudit{}, ErrAudit
			}
			timeline.coverage.beginRestart(interval.Before)
		}
		reports, err := scan.replayScans(p.Approval, review.restart, entries, p.Trust.ExpectedNext.Cursor, p.Comparisons)
		if err != nil {
			return ReplacementAudit{}, err
		}
		if len(reports) > MaxAuditScans-len(review.replacement.Scans) {
			return ReplacementAudit{}, ErrAudit
		}
		review.replacement.Scans = append(review.replacement.Scans, reports...)
		review.replacement.Drifts += scan.drifts
		review.replacement.Attributed += scan.attributed
		review.boundaries[2] = p.Trust.ExpectedNext
		review.publications = append(review.publications, publicationCoverage{
			end: p.Trust.ExpectedNext, gaps: GenerationReport{Scans: reports}.gaps(),
		})
		review.journalKeySHA256 = fingerprint(p.Trust.Source.Authority.PublicKey)
		review.restart = scan.last
		review.restart.first = true
	}
	return review, nil
}
