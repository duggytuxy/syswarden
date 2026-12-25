package alertview

import (
	"crypto/sha256"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// TimelinePin identifies one complete private v2 page. Pin the canonical
// bytes separately from the page. Authorize the requested projection and
// query independently. A digest by itself grants no access.
type TimelinePin struct {
	SHA256                  [sha256.Size]byte `json:"-"`
	Scope, Selection, Group string            `json:"-"`
	Revision                uint64            `json:"-"`
}

// ReadPinnedSummary counts the whole verified page without disclosing
// event times, groups or keys. Require summary and page coverage rights.
// Keep the private page inside the trusted reader for the entire lease.
func ReadPinnedSummary(data []byte, pin TimelinePin, now time.Time) (CoverageSummary, error) {
	frame, err := readPinnedCoverage(data, pin, now)
	if err != nil {
		return CoverageSummary{}, ErrUnavailable
	}
	return projectCoverageSummary(frame, SummaryQuery{}, nil)
}

// ReadPinnedFilteredSummary requires a grant for this exact nonempty query.
// Never fall back to the full population. Only coverage and the original
// expiry describe the whole page. Individual rating gaps remain private.
func ReadPinnedFilteredSummary(data []byte, pin TimelinePin, now time.Time, query SummaryQuery) (FilteredSummary, error) {
	frame, err := filteredCoverage(data, pin, now, query)
	if err != nil {
		return FilteredSummary{}, ErrUnavailable
	}
	summary, err := projectCoverageSummary(frame, query, nil)
	if err != nil {
		return FilteredSummary{}, ErrUnavailable
	}
	return FilteredSummary{CoverageSummary: summary, Query: query}, nil
}

// ReadPinnedTimeline uses the same ordering and redaction as a live
// authorized projection. The caller must enforce a current viewer lease
// around this operation and discard all output on revocation.
func ReadPinnedTimeline(data []byte, pin TimelinePin, now time.Time) (ReceiptTimeline, error) {
	frame, err := readPinnedCoverage(data, pin, now)
	if err != nil {
		return ReceiptTimeline{}, err
	}
	return receiptTimeline(frame, SummaryQuery{})
}

// ReadPinnedContext projects both views from the same verified page. The
// caller must authorize contextual disclosure as well as the full timeline.
func ReadPinnedContext(data []byte, pin TimelinePin, now time.Time) (ReceiptTimeline, []v5.ReceiptWindow, error) {
	frame, err := readPinnedCoverage(data, pin, now)
	if err != nil {
		return ReceiptTimeline{}, nil, err
	}
	return receiptContext(frame, SummaryQuery{})
}

// ReadPinnedFilteredTimeline and ReadPinnedFilteredContext are the
// narrowed counterparts of the full-page readers. The caller must bind the
// exact nonempty query and permissions to the same lease as the page pin.
// Source coverage describes the authorized page, never the filtered subset.
func ReadPinnedFilteredTimeline(data []byte, pin TimelinePin, now time.Time, query SummaryQuery) (ReceiptTimeline, error) {
	frame, err := filteredCoverage(data, pin, now, query)
	if err != nil {
		return ReceiptTimeline{}, ErrUnavailable
	}
	return receiptTimeline(frame, query)
}

// ReadPinnedFilteredContext requires separate permission for group windows.
// Both projections use one canonical page and one filter decision per event.
func ReadPinnedFilteredContext(data []byte, pin TimelinePin, now time.Time, query SummaryQuery) (ReceiptTimeline, []v5.ReceiptWindow, error) {
	frame, err := filteredCoverage(data, pin, now, query)
	if err != nil {
		return ReceiptTimeline{}, nil, ErrUnavailable
	}
	return receiptContext(frame, query)
}

func filteredCoverage(data []byte, pin TimelinePin, now time.Time, query SummaryQuery) (v5.CoverageTriage, error) {
	if !query.valid() || query.SeverityGaps {
		return v5.CoverageTriage{}, ErrUnavailable
	}
	return readPinnedCoverage(data, pin, now)
}

func readPinnedCoverage(data []byte, pin TimelinePin, now time.Time) (v5.CoverageTriage, error) {
	if len(data) == 0 || len(data) > v5.MaxTriageBytes || sha256.Sum256(data) != pin.SHA256 {
		return v5.CoverageTriage{}, ErrUnavailable
	}
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil || frame.Scope != pin.Scope || frame.Selection != pin.Selection ||
		frame.Revision != pin.Revision || frame.Group != pin.Group || now.Unix() < frame.At || now.Unix() >= frame.Until {
		return v5.CoverageTriage{}, ErrUnavailable
	}
	return frame, nil
}

// ReadPinnedSeverityGaps counts the reasons for uncertain severity in the
// exact authorized population. Require a separate disclosure decision for
// these counts and another for optional ages. The query only narrows rows.
// A query flag must never turn a plain summary into a detailed breakdown.
func ReadPinnedSeverityGaps(data []byte, pin TimelinePin, now time.Time, filtered bool, query SummaryQuery, includeAges bool) (SeverityGapSummary, v5.ReceiptAges, error) {
	if !validSummarySelection(filtered, query) {
		return SeverityGapSummary{}, v5.ReceiptAges{}, ErrUnavailable
	}
	frame, err := readPinnedCoverage(data, pin, now)
	if err != nil {
		return SeverityGapSummary{}, v5.ReceiptAges{}, ErrUnavailable
	}
	var result SeverityGapSummary
	var ages v5.ReceiptAges
	var visible []bool
	if includeAges {
		visible = make([]bool, len(frame.Events))
	}
	result.CoverageSummary, err = countSummary(frame, query, &result.SeverityGaps, visible)
	if err == nil && includeAges {
		ages, err = frame.VisibleReceiptAges(visible)
	}
	if err != nil {
		return SeverityGapSummary{}, v5.ReceiptAges{}, ErrUnavailable
	}
	return result, ages, nil
}
