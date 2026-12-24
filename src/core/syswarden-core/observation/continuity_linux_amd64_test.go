package observation

import (
	"math"
	"sync"
	"testing"
)

func TestMonitorReplacementPreservesFinalLoss(t *testing.T) {
	for _, accounting := range []Accounting{Reported, MissingFinal, LowerBound} {
		t.Run(string(accounting), func(t *testing.T) {
			old, next := NewBuffer(), NewBuffer()
			m, independent := old.Monitor(), old.Monitor()
			old.ReportLoss(3)
			if !old.Offer(Sample{4, File}) || m.Poll().SequenceGaps != 3 {
				t.Fatal("invalid source interval")
			}
			old.Drain()
			old.Offer(Sample{5, Process})
			if accounting == LowerBound {
				old.ReportLoss(math.MaxUint64)
			} else if accounting == Reported {
				if _, ok := old.SealWithLoss(7, 5); !ok {
					t.Fatal("final totals rejected")
				}
			}
			old.Close()
			next.Offer(Sample{2, Authentication})
			next.ReportLoss(1)
			before := next.Status()
			replacement, final, ok := next.ContinueMonitor(m)
			if !ok || final.Current != old.Status() || final.Current.Accounting() != accounting ||
				final.ConsumedElsewhere != 1 || final.DiscardedOnClose != 1 {
				t.Fatal("lost the terminal interval", final)
			}
			switch accounting {
			case Reported:
				if final.SequenceGaps != 2 || final.ProducerDrops != 2 {
					t.Fatal("earlier loss counted twice", final)
				}
			case MissingFinal:
				if final.Current.FinalKnown || final.Current.FinalLossKnown || final.ProducerDrops != 0 {
					t.Fatal("missing totals presented as confirmed", final)
				}
			case LowerBound:
				if final.ProducerDrops != math.MaxUint64-3 {
					t.Fatal("loss wrapped at replacement", final)
				}
			}
			if m.Poll() != (Interval{Current: old.Status()}) || independent.Poll().DiscardedOnClose != 1 {
				t.Fatal("handoff redirected a copy or consumed an independent interval")
			}
			if got := replacement.Poll(); got != (Interval{Current: before, ProducerDrops: 1, SequenceGaps: 1}) || next.Status() != before {
				t.Fatal("replacement inherited counters or lost early samples", got)
			}
			if batch, interval := next.DrainInterval(); len(batch) != 1 || batch[0].Sequence != 2 || interval.SequenceGaps != 1 {
				t.Fatal("monitor consumed a queued sample or draining subscription")
			}
		})
	}
}

func TestMonitorReplacementRequiresClosedSourceAndOpenTarget(t *testing.T) {
	old, next := NewBuffer(), NewBuffer()
	m := old.Monitor()
	old.ReportLoss(4)
	refuse := func(b *Buffer, prior Monitor) {
		t.Helper()
		if got, final, ok := b.ContinueMonitor(prior); ok || got != (Monitor{}) || final != (Interval{}) {
			t.Fatal("invalid transition released a monitor or interval")
		}
	}
	refuse(next, m)
	old.Seal()
	refuse(next, m)
	old.Close()
	sealed, closed := NewBuffer(), NewBuffer()
	sealed.Seal()
	closed.Close()
	for _, b := range []*Buffer{nil, {}, old, sealed, closed} {
		refuse(b, m)
	}
	refuse(next, Monitor{})
	alias := m
	if _, final, ok := next.ContinueMonitor(alias); !ok || final.ProducerDrops != 4 {
		t.Fatal("refusal changed the old interval")
	}
	refuse(NewBuffer(), m)
}

func TestMonitorReplacementConcurrentAliases(t *testing.T) {
	old, next := NewBuffer(), NewBuffer()
	m := old.Monitor()
	old.Offer(Sample{2, Process})
	old.Close()
	var workers sync.WaitGroup
	var last [8]Interval
	var success [8]bool
	for i := range last {
		workers.Go(func() {
			if i%2 == 0 {
				last[i] = m.Poll()
			} else {
				_, last[i], success[i] = next.ContinueMonitor(m)
			}
		})
	}
	workers.Wait()
	var transitions int
	var gaps, discarded uint64
	for i, report := range last {
		if success[i] {
			transitions++
		}
		gaps += report.SequenceGaps
		discarded += report.DiscardedOnClose
	}
	if transitions != 1 || gaps != 1 || discarded != 1 {
		t.Fatal("concurrent handoff repeated or lost a terminal interval")
	}
}
