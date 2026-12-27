package observation

import v5 "syswarden-core/contracts/v5"

// Monitor is a read-only subscription to one stream. Copies share one
// baseline. It has no sample, drain, producer or shutdown operations.
type Monitor struct {
	cursor *monitorCursor
}

type monitorCursor struct {
	stream     *bufferState
	previous   BufferStatus // Protected by stream.mu, including across copies.
	handedOff  bool
	ordinary   bool // First successful poll reserves the subscription mode.
	identity   v5.NodeIdentity
	observedAt int64
}

// Monitor creates an independent subscription, including after closure.
// The stream keeps no subscriber list. Drop the handle to stop monitoring.
func (b *Buffer) Monitor() Monitor {
	if b == nil || b.state == nil {
		return Monitor{}
	}
	return Monitor{cursor: &monitorCursor{stream: b.state}}
}

// Poll reports changes since this monitor's last poll. The first poll
// covers the stream since creation. All drains count as ConsumedElsewhere.
// A zero monitor or a subscription reserved for PollCoverage returns the
// unavailable status without advancing any interval.
func (m Monitor) Poll() Interval {
	unavailable := Interval{Current: BufferStatus{Closed: true, Degraded: true}}
	if m.cursor == nil {
		return unavailable
	}
	s := m.cursor.stream
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.cursor.observedAt != 0 {
		return unavailable
	}
	m.cursor.ordinary = true
	return m.pollLocked()
}

func (m Monitor) pollLocked() Interval {
	now := m.cursor.stream.status.snapshot()
	change := changesSince(m.cursor.previous, now)
	m.cursor.previous, change.Current = now, now
	return change
}

// ContinueMonitor reports the last interval of a closed subscription
// and creates an independent monitor of this open replacement buffer.
// Check the returned final accounting, including missing producer totals.
// The first new poll counts from creation, never from the previous stream.
// The subscription retains its poll mode and any enrollment and inspection time.
// Use a fresh subscription for a new enrollment.
// Copies of previous stay on the closed stream and can hand off only once.
// A refusal consumes no interval and changes neither buffer.
func (b *Buffer) ContinueMonitor(previous Monitor) (Monitor, Interval, bool) {
	if previous.cursor == nil || b == nil || b.state == nil || previous.cursor.stream == b.state {
		return Monitor{}, Interval{}, false
	}
	old := previous.cursor.stream
	// Closure is irreversible. Only after establishing it can we lock
	// both streams in the fixed order open then closed.
	old.mu.Lock()
	closed := old.status.Closed
	old.mu.Unlock()
	if !closed {
		return Monitor{}, Interval{}, false
	}
	next := b.lockOpen()
	if next == nil {
		return Monitor{}, Interval{}, false
	}
	defer next.mu.Unlock()
	if next.status.Sealed {
		return Monitor{}, Interval{}, false
	}
	old.mu.Lock()
	defer old.mu.Unlock()
	if previous.cursor.handedOff {
		return Monitor{}, Interval{}, false
	}
	replacement := b.Monitor()
	replacement.cursor.ordinary = previous.cursor.ordinary
	replacement.cursor.identity = previous.cursor.identity
	replacement.cursor.observedAt = previous.cursor.observedAt
	previous.cursor.handedOff = true
	return replacement, previous.pollLocked(), true
}

// Accounting describes final counter availability separately from loss.
// Even reported totals can describe a degraded or discarded stream.
type Accounting string

const (
	Collecting   Accounting = "collecting"
	MissingFinal Accounting = "missing_final"
	Draining     Accounting = "draining"
	LowerBound   Accounting = "lower_bound"
	Reported     Accounting = "reported"
)

// Accounting reports the state of a single status snapshot. Check
// FinalKnown and FinalLossKnown to distinguish missing producer totals.
func (s BufferStatus) Accounting() Accounting {
	switch {
	case s.Saturated:
		return LowerBound
	case !s.Closed && !s.Sealed:
		return Collecting
	case !s.Sealed || !s.FinalKnown || !s.FinalLossKnown:
		return MissingFinal
	case s.Pending > 0:
		return Draining
	default:
		return Reported
	}
}

// CoverageInterval keeps optional queue accounting separate from the
// native assessment at poll time. The assessment cannot certify the interval.
type CoverageInterval struct {
	Queue    Interval      `json:"-"`
	Fallback LocalCoverage `json:"-"`
}

// PollCoverage binds this subscription to one independently authorized
// node and epoch on first use. Supply the inspection second separately.
// A refused lookup leaves the interval available. A missing report keeps
// all native states unknown. Use a separate subscriber for ordinary Poll.
func (m Monitor) PollCoverage(identity v5.NodeIdentity, now int64, report LocalAssessment) (CoverageInterval, bool) {
	coverage, ok := report.At(identity, now)
	if !ok || m.cursor == nil {
		return CoverageInterval{}, false
	}
	c := m.cursor
	c.stream.mu.Lock()
	defer c.stream.mu.Unlock()
	if c.ordinary || c.handedOff || now < c.observedAt || c.observedAt != 0 && c.identity != identity {
		return CoverageInterval{}, false
	}
	c.identity, c.observedAt = identity, now
	return CoverageInterval{Queue: m.pollLocked(), Fallback: coverage}, true
}
