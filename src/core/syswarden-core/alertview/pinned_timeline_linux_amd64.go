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
	if len(data) == 0 || len(data) > v5.MaxTriageBytes || sha256.Sum256(data) != pin.SHA256 {
		return ReceiptTimeline{}, ErrUnavailable
	}
	frame, err := v5.DecodeCoverageTriage(data)
	if err != nil || frame.Scope != pin.Scope || frame.Selection != pin.Selection ||
		frame.Revision != pin.Revision || frame.Group != pin.Group || now.Unix() < frame.At || now.Unix() >= frame.Until {
		return ReceiptTimeline{}, ErrUnavailable
	}
	return receiptTimeline(frame, SummaryQuery{})
}
