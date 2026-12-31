package barracuda

import (
	"bufio"
	"bytes"
	"io"
	"net/netip"

	v5 "syswarden-core/contracts/v5"
)

type firstRecord struct {
	window   int
	original string
}

// Keep one entry per application and log ID. The pair reader has already
// counted every additional copy within a window. An ID seen in three windows
// contributes one unique record and two prior-window repeats.
func replay(pairs []Pair) (v5.BarracudaReplay, map[string]firstRecord, error) {
	if len(pairs) < 2 || len(pairs) > v5.MaxBarracudaWindows {
		return v5.BarracudaReplay{}, nil, errInput
	}
	r := v5.BarracudaReplay{Schema: v5.BarracudaReplaySchema, Windows: len(pairs)}
	seen := make(map[string]firstRecord)
	firstLock := make(map[netip.Addr]int)
	for i, p := range pairs {
		if len(p.first.rows) == 0 || p.first.scope != pairs[0].first.scope || (i > 0 && !p.firstAt.After(pairs[i-1].nextAt)) {
			return v5.BarracudaReplay{}, nil, errInput
		}
		r.Deliveries += p.comparison.FirstUnique + p.comparison.NewRecords + p.comparison.Duplicates
		r.LocalRepeats += p.comparison.Duplicates
		for _, b := range [...]Batch{p.first, p.next} {
			for _, row := range b.rows {
				if prior, ok := seen[row.eventID]; ok {
					if prior.original != row.original {
						return v5.BarracudaReplay{}, nil, errCollision
					}
					r.PriorRepeats++
					continue
				}
				seen[row.eventID] = firstRecord{window: i, original: row.original}
				if row.action != "DENY" {
					continue
				}
				r.Denials++
				if !row.lockReported {
					continue
				}
				r.LockReports++
				switch first, ok := firstLock[row.client]; {
				case !ok:
					firstLock[row.client] = i
				case first >= 0 && first < i:
					firstLock[row.client] = -1
					r.Returning++
				}
			}
		}
	}
	r.Unique = len(seen)
	r.Clients = len(firstLock)
	return r, seen, nil
}

// ReadReplay accepts two to eight canonical pair documents, one per line.
// ReadSlice includes the newline. A truncated final document or any surplus
// input invalidates all counts, including those from previous complete lines.
func ReadReplay(input io.Reader) (v5.BarracudaReplay, error) {
	if input == nil {
		return v5.BarracudaReplay{}, errInput
	}
	reader := bufio.NewReaderSize(input, maxPairBytes)
	var pairs []Pair
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil || len(pairs) == v5.MaxBarracudaWindows {
			return v5.BarracudaReplay{}, errInput
		}
		pair, err := ReadPair(bytes.NewReader(line))
		if err != nil {
			return v5.BarracudaReplay{}, err
		}
		pairs = append(pairs, pair)
	}
	r, _, err := replay(pairs)
	return r, err
}

// ReplayIndex is private. A count report alone cannot build this index.
// Its first receipts remain tied to the original authenticated windows.
type ReplayIndex struct {
	windows []History
	seen    map[string]firstRecord
}

// VerifyReplay requires independently pinned outer anchors as well as each
// window's own verified checkpoint. The end of one window must be the exact
// start of the next. No trusted clock or sender is inferred from this check.
func VerifyReplay(report []byte, start, end v5.JournalCheckpointAnchor, windows ...History) (ReplayIndex, error) {
	expected, err := v5.DecodeBarracudaReplay(report)
	if err != nil || len(windows) != expected.Windows || windows[0].start != start || windows[len(windows)-1].end != end {
		return ReplayIndex{}, errInput
	}
	pairs := make([]Pair, len(windows))
	for i, w := range windows {
		if i > 0 && (windows[i-1].end != w.start || windows[i-1].recordedAt.After(w.pair.firstAt)) {
			return ReplayIndex{}, errInput
		}
		pairs[i] = w.pair
	}
	got, seen, err := replay(pairs)
	if err != nil || got != expected {
		return ReplayIndex{}, errInput
	}
	return ReplayIndex{windows: append([]History(nil), windows...), seen: seen}, nil
}

// Correlate looks up the earliest receipt of an independently supplied
// client lock. A later delivery cannot replace its record or move its origin.
func (r ReplayIndex) Correlate(lock Lock) (LockRecord, error) {
	h, err := r.origin(lock)
	if err != nil {
		return LockRecord{}, errInput
	}
	return h.Correlate(lock)
}

func (r ReplayIndex) origin(lock Lock) (History, error) {
	if !token.MatchString(lock.Scope.Application) || !token.MatchString(lock.LogID) {
		return History{}, errInput
	}
	first, ok := r.seen[logKey(lock.Scope.Application, lock.LogID)]
	if !ok || lock.PayloadSHA256 != first.original {
		return History{}, errInput
	}
	return r.windows[first.window], nil
}
