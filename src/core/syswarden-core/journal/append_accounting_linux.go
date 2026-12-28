package journal

import "math"

// AppendAccounting records completed Append calls on one handle. It counts
// attempts, not distinct events. It cannot measure losses before submission
// or restore the counters of a previous writer after reopening a segment.
// Unless Saturated, Attempts equals the sum of the seven outcome counters.
type AppendAccounting struct {
	Attempts     uint64
	Acknowledged uint64 // Fully written, synchronized and verified.
	Full         uint64 // Frame or byte capacity refused the append.
	Pressure     uint64 // Filesystem space or inode reserves prevented the write.
	Conflicts    uint64 // The caller supplied a different cursor.
	Invalid      uint64 // The observation could not be encoded.
	Unavailable  uint64 // Other pre-write refusals, including a poisoned handle.
	Uncertain    uint64 // Write attempted without a verified acknowledgement.
	Saturated    bool   // At least one counter could no longer advance.
}

// AppendAccounting returns a consistent copy even after Close. A new handle
// starts with zero counts, including when reading authenticated history.
func (s *Segment) AppendAccounting() AppendAccounting {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appends
}

// The segment mutex covers both increments and the append they describe.
func (a *AppendAccounting) record(outcome *uint64) {
	for _, counter := range []*uint64{&a.Attempts, outcome} {
		if *counter == math.MaxUint64 {
			a.Saturated = true
		} else {
			*counter++
		}
	}
}
