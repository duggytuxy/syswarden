package alertview

import (
	"crypto/sha256"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// TimelinePin identifies one complete private v2 page for a viewer already
// authorized to see all receipts, grouping and coverage. Pin the canonical
// bytes separately from the page. A digest by itself grants no access.
type TimelinePin struct {
	SHA256                  [sha256.Size]byte `json:"-"`
	Scope, Selection, Group string            `json:"-"`
	Revision                uint64            `json:"-"`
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
