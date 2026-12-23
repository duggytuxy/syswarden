package observation

import (
	"math"
	"sync"
	"testing"
)

func TestMonitorIndependentLossIntervals(t *testing.T) {
	b := NewBuffer()
	fast, slow := b.Monitor(), b.Monitor()
	alias := fast
	b.ReportLoss(3)
	if !b.Offer(Sample{Sequence: 4, Kind: File}) || b.Offer(Sample{Sequence: 4, Kind: Process}) {
		t.Fatal("invalid fixture")
	}
	before := b.Status()
	first := fast.Poll()
	if first != (Interval{Current: before, Invalid: 1, ProducerDrops: 3, SequenceGaps: 3}) ||
		before.Accounting() != Collecting || !before.Degraded || before.Pending != 1 {
		t.Fatal("monitor missed initial loss", first)
	}
	if next := alias.Poll(); next != (Interval{Current: before}) || b.Status() != before {
		t.Fatal("monitor copy replayed loss or changed the queue", next)
	}
	batch, drained := b.DrainInterval()
	if len(batch) != 1 || batch[0].Sequence != 4 || drained.Invalid != 1 || drained.ProducerDrops != 3 ||
		drained.SequenceGaps != 3 || drained.ConsumedElsewhere != 0 {
		t.Fatal("monitor changed the draining subscriber", batch, drained)
	}
	if !b.Offer(Sample{Sequence: 5, Kind: Authentication}) {
		t.Fatal("monitor stopped input")
	}
	cut, ok := b.SealWithLoss(8, 6)
	if !ok || cut.Accounting() != Draining {
		t.Fatal("final totals hid pending work")
	}
	if got := fast.Poll(); got != (Interval{Current: cut, ProducerDrops: 3, SequenceGaps: 3, ConsumedElsewhere: 1}) {
		t.Fatal("unexpected monitor change", got)
	}
	b.Close()
	final := b.Status()
	if final.Accounting() != Reported || !final.Degraded || final.DiscardedOnClose != 1 {
		t.Fatal("final report lost the shutdown discard", final)
	}
	if got := alias.Poll(); got != (Interval{Current: final, DiscardedOnClose: 1}) {
		t.Fatal("late discard missed or earlier loss counted again", got)
	}
	want := Interval{Current: final, ProducerDrops: 6, SequenceGaps: 6, Invalid: 1, ConsumedElsewhere: 1, DiscardedOnClose: 1}
	if slow.Poll() != want || b.Monitor().Poll() != want || slow.Poll() != (Interval{Current: final}) {
		t.Fatal("independent cursor lost or repeated terminal counters")
	}
}

func TestMonitorUnavailableAndSaturated(t *testing.T) {
	for _, m := range []Monitor{{}, (*Buffer)(nil).Monitor(), (&Buffer{}).Monitor()} {
		if got := m.Poll().Current; !got.Degraded || !got.Closed || got.Accounting() != MissingFinal {
			t.Fatal("absent monitor suggested coverage", got)
		}
	}
	for _, stop := range []func(*Buffer){
		func(b *Buffer) { b.Close() },
		func(b *Buffer) { b.Seal() },
		func(b *Buffer) { b.SealAt(0) },
	} {
		b := NewBuffer()
		stop(b)
		if b.Monitor().Poll().Current.Accounting() != MissingFinal {
			t.Fatal("unconfirmed zero became a final report")
		}
	}
	b := NewBuffer()
	if cut, ok := b.SealWithLoss(0, 0); !ok || cut.Accounting() != Reported || cut.Degraded {
		t.Fatal("confirmed zero was unavailable")
	}
	b = NewBuffer()
	m := b.Monitor()
	b.ReportLoss(math.MaxUint64 - 2)
	m.Poll()
	b.ReportLoss(3)
	b.Close()
	if got := m.Poll(); got.ProducerDrops != 2 || got.Current.Accounting() != LowerBound ||
		!got.Current.Degraded || got.Current.FinalLossKnown {
		t.Fatal("saturated count treated as exact", got)
	}
}

func TestMonitorConcurrentReadAndDrain(t *testing.T) {
	b := NewBuffer()
	m := b.Monitor()
	const n = 2 * BufferCapacity
	for i := uint64(1); i <= n; i++ {
		b.Offer(Sample{Sequence: i, Kind: Process})
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		for range BufferCapacity / DrainLimit {
			b.DrainInterval()
		}
	})
	workers.Go(func() { b.SealWithLoss(n+2, 2) })
	var reads [16]Interval
	for i := range reads {
		workers.Go(func() { reads[i] = m.Poll() })
	}
	workers.Wait()
	last := m.Poll()
	var consumed, full, gaps, drops uint64
	for _, x := range append(reads[:], last) {
		consumed += x.ConsumedElsewhere
		full += x.DroppedFull
		gaps += x.SequenceGaps
		drops += x.ProducerDrops
		if x.SequenceGaps != x.ProducerDrops || x.Current.Pending+x.Current.Consumed != BufferCapacity {
			t.Fatal("split cutoff or inconsistent queue", x)
		}
	}
	if consumed != BufferCapacity || full != BufferCapacity || gaps != 2 || drops != 2 ||
		last.Current.Accounting() != Reported || !last.Current.Degraded {
		t.Fatal("monitor copies disagreed about the stream", last)
	}
}
