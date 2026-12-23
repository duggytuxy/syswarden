package observation

// Monitor is a read-only subscription to one stream. Copies share one
// baseline. It has no sample, drain, producer or shutdown operations.
type Monitor struct {
	cursor *monitorCursor
}

type monitorCursor struct {
	stream   *bufferState
	previous BufferStatus // Protected by stream.mu, including across copies.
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
// A zero monitor reports a closed, degraded stream with no final report.
func (m Monitor) Poll() Interval {
	if m.cursor == nil {
		return Interval{Current: BufferStatus{Closed: true, Degraded: true}}
	}
	s := m.cursor.stream
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.status.snapshot()
	change := changesSince(m.cursor.previous, now)
	m.cursor.previous, change.Current = now, now
	return change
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
