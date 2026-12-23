package observation

import (
	"math"
	"sync"
	"testing"
)

func TestSealAtReportsTailOnce(t *testing.T) {
	b := NewBuffer()
	alias := *b
	if !b.Offer(Sample{Sequence: 3, Kind: File}) {
		t.Fatal("first offer refused")
	}
	if batch, interval := b.DrainInterval(); len(batch) != 1 || interval.SequenceGaps != 2 {
		t.Fatal("initial gap lost", interval)
	}
	b.ReportLoss(4)
	cut, ok := alias.SealAt(7)
	if !ok || !cut.Sealed || !cut.FinalKnown || cut.FinalSequence != 7 || cut.LastSequence != 3 ||
		cut.SequenceGaps != 6 || cut.ProducerDrops != 4 || !cut.Degraded || cut.Saturated {
		t.Fatal("cutoff changed the observed position or combined loss signals", cut)
	}
	if again, ok := b.SealAt(7); !ok || again != cut || b.Seal() != cut {
		t.Fatal("repeated seal changed the accounting")
	}
	b.ReportLoss(10)
	if b.Offer(Sample{Sequence: 4, Kind: File}) {
		t.Fatal("accepted a late offer")
	}
	if batch, tail := b.DrainInterval(); batch != nil || tail != (Interval{Current: cut, ProducerDrops: 4, SequenceGaps: 4}) {
		t.Fatal("expected a loss-only interval", tail)
	}
	if _, again := alias.DrainInterval(); again != (Interval{Current: cut}) {
		t.Fatal("tail counted twice", again)
	}
	b.Close()
	cut.Closed = true
	if got, ok := b.SealAt(7); ok || got != cut {
		t.Fatal("closed stream accepted a seal", got)
	}
}

func TestSealAtBoundariesAndRefusals(t *testing.T) {
	refuse := func(b *Buffer, final uint64) {
		t.Helper()
		before := b.Status()
		if got, ok := b.SealAt(final); ok || got != before || b.Status() != before {
			t.Fatal("invalid cutoff changed the stream", final, got)
		}
	}
	refuse(nil, 0)
	refuse(&Buffer{}, 0)
	b := NewBuffer()
	b.Seal()
	refuse(b, 0)
	b = NewBuffer()
	if zero, ok := b.SealAt(0); !ok || zero != (BufferStatus{Sealed: true, FinalKnown: true}) {
		t.Fatal("empty producer confused with an unknown cutoff", zero)
	}
	refuse(b, 1)
	b = NewBuffer()
	for seq := uint64(1); seq <= BufferCapacity+1; seq++ {
		b.Offer(Sample{Sequence: seq, Kind: Process})
	}
	refuse(b, BufferCapacity)
	cut, ok := b.SealAt(BufferCapacity + 2)
	if !ok || cut.SequenceGaps != 1 || cut.DroppedFull != 1 || cut.Pending != BufferCapacity {
		t.Fatal("full queue refusal became a gap", cut)
	}
	b.Close()
	if batch, tail := b.DrainInterval(); batch != nil || tail.DiscardedOnClose != BufferCapacity ||
		tail.SequenceGaps != 1 || tail.DroppedFull != 1 || !tail.Current.FinalKnown {
		t.Fatal("early close lost the tail or pending samples", tail)
	}
	for _, seq := range []uint64{0, 1} {
		b = NewBuffer()
		if seq != 0 {
			b.Offer(Sample{Sequence: seq, Kind: Process})
		}
		got, ok := b.SealAt(math.MaxUint64)
		if !ok || !got.Saturated || !got.Degraded || got.SequenceGaps != math.MaxUint64-seq || got.LastSequence != seq {
			t.Fatal("unbounded final sequence wrapped or cleared saturation", got)
		}
	}
}

func TestSealAtConcurrentCutoffs(t *testing.T) {
	b := NewBuffer()
	alias := *b
	var wg sync.WaitGroup
	var first, second bool
	wg.Go(func() { _, first = b.SealAt(1) })
	wg.Go(func() { _, second = alias.SealAt(2) })
	wg.Wait()
	cut := b.Status()
	if first == second || first != (cut.FinalSequence == 1) || second != (cut.FinalSequence == 2) ||
		cut.SequenceGaps != cut.FinalSequence || !cut.FinalKnown || !cut.Sealed {
		t.Fatal("conflicting cutoffs both won or lost", cut)
	}
}

func TestSealPreservesPendingIntervals(t *testing.T) {
	b := NewBuffer()
	copyOfBuffer := *b
	for seq := uint64(1); seq <= BufferCapacity+1; seq++ {
		if b.Offer(Sample{Sequence: seq, Kind: File}) != (seq <= BufferCapacity) {
			t.Fatal("unexpected offer result")
		}
	}
	b.ReportLoss(3)
	at := copyOfBuffer.Seal()
	if !at.Sealed || at.Closed || at.Pending != BufferCapacity || at.DroppedFull != 1 || !at.Degraded {
		t.Fatal(at)
	}
	b.ReportLoss(5)
	if b.Offer(Sample{}) || b.Offer(Sample{Sequence: BufferCapacity + 2, Kind: File}) || b.Seal() != at {
		t.Fatal("input changed after seal")
	}
	for i := range BufferCapacity / DrainLimit {
		batch, x := copyOfBuffer.DrainInterval()
		if len(batch) != DrainLimit || !x.Current.Sealed || x.Current.Closed || !x.Current.Degraded {
			t.Fatal(x)
		}
		for j, s := range batch {
			if s.Sequence != uint64(i*DrainLimit+j+1) || s.Kind != File {
				t.Fatal(s)
			}
		}
		if i == 0 && (x.ProducerDrops != 3 || x.DroppedFull != 1) || i > 0 && (x.ProducerDrops != 0 || x.DroppedFull != 0) {
			t.Fatal(x)
		}
	}
	b.Close()
	if got := b.Seal(); !got.Closed || !got.Sealed || got.Consumed != BufferCapacity || got.DiscardedOnClose != 0 {
		t.Fatal(got)
	}
}

func TestSealRacesAndEarlyClose(t *testing.T) {
	for _, invalid := range []*Buffer{nil, {}} {
		if got := invalid.Seal(); !got.Closed || !got.Degraded || got.Sealed {
			t.Fatal(got)
		}
	}
	b := NewBuffer()
	b.Close()
	if got := b.Seal(); got != (BufferStatus{Closed: true}) {
		t.Fatal(got)
	}
	for range 32 {
		b := NewBuffer()
		var accepted uint64
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			for i := uint64(1); i <= BufferCapacity; i++ {
				if b.Offer(Sample{Sequence: i, Kind: Process}) {
					accepted++
				}
			}
		})
		close(start)
		at := b.Seal()
		wg.Wait()
		if !at.Sealed || at != b.Status() || at.Pending != accepted || at.LastSequence != accepted {
			t.Fatal("non-atomic cutoff")
		}
	}
	b = NewBuffer()
	for i := uint64(1); i <= DrainLimit+3; i++ {
		b.Offer(Sample{Sequence: i, Kind: File})
	}
	b.Seal()
	b.Drain()
	b.Close()
	_, x := b.DrainInterval()
	if x.ConsumedElsewhere != DrainLimit || x.DiscardedOnClose != 3 || !x.Current.Closed || !x.Current.Degraded {
		t.Fatal(x)
	}
}
