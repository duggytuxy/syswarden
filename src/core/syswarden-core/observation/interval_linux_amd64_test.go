package observation

import (
	"math"
	"sync"
	"testing"
)

func TestDrainIntervalAccountsForOtherConsumersAndClosure(t *testing.T) {
	for _, b := range []*Buffer{nil, {}} {
		samples, window := b.DrainInterval()
		if samples != nil || !window.Current.Closed || !window.Current.Degraded {
			t.Fatal("absent stream claimed coverage")
		}
	}
	b := NewBuffer()
	alias := *b
	b.ReportLoss(3)
	b.Offer(Sample{Sequence: 4, Kind: File})
	b.Offer(Sample{Sequence: 4, Kind: File})
	for i := uint64(5); i <= BufferCapacity+4; i++ {
		b.Offer(Sample{Sequence: i, Kind: Process})
	}
	samples, first := alias.DrainInterval()
	if len(samples) != DrainLimit || samples[0].Sequence != 4 || first.Current != b.Status() ||
		first.SequenceGaps != 3 || first.ProducerDrops != 3 || first.Invalid != 1 || first.DroppedFull != 1 || first.ConsumedElsewhere != 0 {
		t.Fatal("inconsistent initial window", first)
	}
	b.Drain()
	b.ReportLoss(1)
	alias.Close()
	samples, last := b.DrainInterval()
	if samples != nil || last.Current != b.Status() || !last.Current.Closed || last.ConsumedElsewhere != DrainLimit ||
		last.DiscardedOnClose != BufferCapacity-2*DrainLimit || last.ProducerDrops != 1 || last.Invalid != 0 || last.DroppedFull != 0 || last.SequenceGaps != 0 {
		t.Fatal("misattributed losses", last)
	}
	if _, again := alias.DrainInterval(); again != (Interval{Current: last.Current}) || !again.Current.Degraded {
		t.Fatal("replayed close or cleared history", again)
	}
}

func TestDrainIntervalEmptyAndSaturated(t *testing.T) {
	b := NewBuffer()
	b.ReportLoss(math.MaxUint64 - 1)
	samples, first := b.DrainInterval()
	if samples != nil || first.ProducerDrops != math.MaxUint64-1 || first.Current.Saturated {
		t.Fatal(first)
	}
	b.ReportLoss(10)
	_, next := b.DrainInterval()
	if next.ProducerDrops != 1 || !next.Current.Saturated || !next.Current.Degraded {
		t.Fatal(next)
	}
	b.ReportLoss(1)
	_, next = b.DrainInterval()
	if next.ProducerDrops != 0 || !next.Current.Saturated {
		t.Fatal("wrapped counter", next)
	}
}

func TestDrainIntervalConcurrentAccounting(t *testing.T) {
	b := NewBuffer()
	const n = 1024
	var workers sync.WaitGroup
	workers.Go(func() {
		for i := uint64(1); i <= n; i++ {
			b.Offer(Sample{Sequence: i, Kind: File})
			b.ReportLoss(1)
		}
	})
	workers.Go(func() {
		for range n / DrainLimit {
			b.Drain()
		}
	})
	var read, elsewhere, full, lost uint64
	collect := func() {
		batch, w := b.DrainInterval()
		read += uint64(len(batch))
		elsewhere += w.ConsumedElsewhere
		full += w.DroppedFull
		lost += w.ProducerDrops
		if w.Current.Consumed != read+elsewhere || w.Current.DroppedFull != full || w.Current.ProducerDrops != lost ||
			w.Current.LastSequence != w.Current.Pending+read+elsewhere+full {
			t.Error("inconsistent snapshot", w)
		}
	}
	for range n / DrainLimit {
		collect()
	}
	workers.Wait()
	for range BufferCapacity/DrainLimit + 1 {
		collect()
	}
	if read+elsewhere+full != n || lost != n {
		t.Fatal("unaccounted input")
	}
}
