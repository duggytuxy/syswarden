package v5

import (
	"slices"
	"time"
)

// ReceiptWindow describes one group on a validated coverage page. Between
// and Tied count receipts in OTHER groups, strictly inside the open interval
// and exactly on either boundary respectively. A single instant has one
// boundary. Instants counts distinct receipt timestamps within this group.
// Peak counts its largest number of receipts at a single instant. Neither
// value measures an event rate. Overlapping windows share observations.
type ReceiptWindow struct {
	Group, Count, Stale, Between, Tied int
	Instants, Peak                     int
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
	// A group may be interleaved with others at the same instant.
	// Retain a single run per group, independent of order within a tie.
	type run struct {
		at    time.Time
		count int
	}
	runs := make([]run, len(windows))
	for _, a := range arrivals {
		w := &windows[a.group]
		r := &runs[a.group]
		if r.count == 0 || !r.at.Equal(a.at) {
			r.at, r.count = a.at, 0
			w.Instants++
		}
		r.count++
		w.Peak = max(w.Peak, r.count)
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

// ReceiptAges is a disjoint count of authorized receipts at the assessment
// second. The five bands start at 0, 60, 300, 3600 and 86400 seconds.
// Stale is a subset of Receipts and follows the original quality field.
// Neither timestamps nor event references are part of this projection.
type ReceiptAges [5]struct{ Receipts, Stale int }

// VisibleReceiptAges includes the assessment second and excludes the
// cutoff second of each shorter window. Authorize this disclosure
// separately. An absent mask must never widen a grant to the entire page.
func (t CoverageTriage) VisibleReceiptAges(visible []bool) (ReceiptAges, error) {
	if visible == nil || len(visible) != len(t.Events) {
		return ReceiptAges{}, ErrInvalidTriage
	}
	if _, err := EncodeCoverageTriage(t); err != nil {
		return ReceiptAges{}, err
	}
	var out ReceiptAges
	for i, selected := range visible {
		if !selected {
			continue
		}
		e := t.Events[i]
		at, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
		if err != nil {
			return ReceiptAges{}, ErrInvalidTriage
		}
		age := t.At - at.Unix()
		// Subtract Unix seconds. A time.Duration can saturate for old receipts.
		band, _ := slices.BinarySearch([]int64{59, 299, 3599, 86399}, age)
		out[band].Receipts++
		if e.Receipt == Stale {
			out[band].Stale++
		}
	}
	return out, nil
}
