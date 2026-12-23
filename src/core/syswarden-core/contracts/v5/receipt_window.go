package v5

import (
	"slices"
	"time"
)

// ReceiptWindow describes one group on a validated coverage page. Between
// and Tied count receipts in OTHER groups, strictly inside the open interval
// and exactly on either boundary respectively. A single instant has one
// boundary. Overlapping windows must never be added as independent totals.
type ReceiptWindow struct {
	Group, Count, Stale, Between, Tied int
	Layer, Severity                    string
	First, Last                        time.Time
}

// ReceiptWindows preserves first appearance order and never exports a bucket
// or event reference. The caller must authorize the entire page, including
// grouping, exact times and context. Receipt order cannot establish causation.
func (t CoverageTriage) ReceiptWindows() ([]ReceiptWindow, error) {
	return t.receiptWindows(nil)
}

// VisibleReceiptWindows compares only receipts selected by a trusted
// reader after authorization of the complete page. The mask is indexed
// by the original event order. A missing or partial selection must not
// fall back to a full-page disclosure.
func (t CoverageTriage) VisibleReceiptWindows(visible []bool) ([]ReceiptWindow, error) {
	if visible == nil || len(visible) != len(t.Events) {
		return nil, ErrInvalidTriage
	}
	return t.receiptWindows(visible)
}

func (t CoverageTriage) receiptWindows(visible []bool) ([]ReceiptWindow, error) {
	if _, err := EncodeCoverageTriage(t); err != nil {
		return nil, err
	}
	type arrival struct {
		at    time.Time
		group int
	}
	var windows []ReceiptWindow
	indices := make(map[string]int)
	arrivals := make([]arrival, 0, len(t.Events))
	for n, e := range t.Events {
		at, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
		if err != nil {
			return nil, ErrInvalidTriage
		}
		i, ok := indices[e.Bucket]
		if !ok {
			i = len(windows)
			indices[e.Bucket] = i
			windows = append(windows, ReceiptWindow{Layer: e.Layer, Severity: e.Severity})
		}
		// Reserve the group's authorized position even when its first
		// receipt is excluded. No hidden time contributes to a boundary.
		if visible != nil && !visible[n] {
			continue
		}
		w := &windows[i]
		if w.Count == 0 {
			w.First, w.Last = at, at
		}
		w.Count++
		if e.Receipt == Stale {
			w.Stale++
		}
		if at.Before(w.First) {
			w.First = at
		}
		if at.After(w.Last) {
			w.Last = at
		}
		arrivals = append(arrivals, arrival{at, i})
	}
	// Index equal instants together. Subtract the current group's own
	// boundary and interior receipts once each, without scanning every pair.
	slices.SortFunc(arrivals, func(a, b arrival) int { return a.at.Compare(b.at) })
	type span struct{ start, end int }
	bounds := make(map[time.Time]span)
	for i, a := range arrivals {
		s, ok := bounds[a.at]
		if !ok {
			s.start = i
		}
		s.end = i + 1
		bounds[a.at] = s
	}
	for i := range windows {
		w := &windows[i]
		if w.Count == 0 {
			continue
		}
		first, last := bounds[w.First], bounds[w.Last]
		w.Tied = first.end - first.start
		if w.First != w.Last {
			w.Tied += last.end - last.start
			w.Between = last.start - first.end
		}
	}
	for _, a := range arrivals {
		w := &windows[a.group]
		if a.at == w.First || a.at == w.Last {
			w.Tied--
		} else {
			w.Between--
		}
	}
	windows = slices.DeleteFunc(windows, func(w ReceiptWindow) bool { return w.Count == 0 })
	for i := range windows {
		windows[i].Group = i + 1
	}
	return windows, nil
}
