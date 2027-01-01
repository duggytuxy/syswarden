package integrity

import (
	"time"

	"syswarden-core/observation"
)

// ReconciliationTiming compares a separately authenticated start with
// the journal's exact terminal time. A zero value means unknown timing.
// Due is the previous comparison's wall deadline within this restart.
// No wall measurement can clear a warning from the monitor's other clock.
type ReconciliationTiming struct {
	Started, Finished, Due time.Time     `json:"-"`
	LateBy                 time.Duration `json:"-"`
}

type scanSchedule struct {
	floor, deadline time.Time
	timing          ReconciliationTiming
}

func (s *scanSchedule) advance(start, end time.Time, gaps observation.FileGaps) bool {
	s.timing = ReconciliationTiming{}
	if start != (time.Time{}) {
		// A complete scan cannot consume its entire work budget. The
		// actual limit also includes work before the start sample.
		if gaps.Incomplete || start != start.UTC() || start.Unix() <= 0 ||
			start.Before(s.floor) || end.Before(start) || end.Sub(start) >= ScanInterval {
			return false
		}
		s.timing = ReconciliationTiming{Started: start, Finished: end, Due: s.deadline}
		if !s.deadline.IsZero() && start.After(s.deadline) {
			// Refuse a saturated duration as well as an unrecorded delay.
			s.timing.LateBy = start.Sub(s.deadline)
			if !gaps.Stale || s.deadline.Add(s.timing.LateBy) != start {
				return false
			}
		}
		s.deadline = start.Add(ScanInterval)
	} else if !gaps.Incomplete {
		// An interruption leaves the prior deadline in force. A complete
		// scan with no start evidence replaces it with an unknown deadline.
		s.deadline = time.Time{}
	}
	if end.After(s.floor) {
		s.floor = end
	}
	return true
}
