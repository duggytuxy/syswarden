package observation

import (
	"math"
	"sync"
	"testing"
)

func TestSealWithLossAccountsForFinalReportOnce(t *testing.T) {
	b := NewBuffer()
	alias := *b
	if !b.Offer(Sample{Sequence: 4, Kind: Authentication}) {
		t.Fatal("first sample rejected")
	}
	b.ReportLoss(3)
	if samples, first := b.DrainInterval(); len(samples) != 1 || first.SequenceGaps != 3 || first.ProducerDrops != 3 {
		t.Fatal("earlier losses missing", first)
	}
	b.ReportLoss(1)
	cut, ok := alias.SealWithLoss(9, 7)
	if !ok || !cut.FinalLossKnown || !cut.FinalKnown || !cut.Sealed || !cut.Degraded ||
		cut.LastSequence != 4 || cut.FinalSequence != 9 || cut.SequenceGaps != 8 || cut.ProducerDrops != 7 {
		t.Fatal("incorrect final coverage", cut)
	}
	if batch, last := b.DrainInterval(); batch != nil || last != (Interval{Current: cut, ProducerDrops: 4, SequenceGaps: 5}) {
		t.Fatal("wrong interval for an empty queue", last)
	}
	b.ReportLoss(2)
	if next, ok := b.SealWithLoss(9, 7); !ok || next != cut {
		t.Fatal("repeat changed the totals")
	}
	if next, ok := b.SealAt(9); !ok || next != cut {
		t.Fatal("matching sequence lost final loss status")
	}
	alias.Close()
	cut.Closed = true
	if _, last := b.DrainInterval(); last != (Interval{Current: cut}) {
		t.Fatal("loss counted twice", last)
	}
}

func TestSealWithLossRejectsConflictingReports(t *testing.T) {
	refuse := func(b *Buffer, seq, total uint64) {
		t.Helper()
		before := b.Status()
		if got, ok := b.SealWithLoss(seq, total); ok || got != before || b.Status() != before {
			t.Fatal("rejected report changed the stream", got)
		}
	}
	refuse(nil, 0, 0)
	refuse(&Buffer{}, 0, 0)
	b := NewBuffer()
	b.Offer(Sample{Sequence: 3, Kind: Process})
	b.ReportLoss(2)
	refuse(b, 5, 1)
	refuse(b, 2, 4)
	if _, ok := b.SealWithLoss(5, 4); !ok {
		t.Fatal("valid cutoff refused after stale totals")
	}
	refuse(b, 5, 5)
	refuse(b, 6, 4)
	b.Close()
	refuse(b, 5, 4)
	b = NewBuffer()
	b.Seal()
	refuse(b, 0, 0)
	b = NewBuffer()
	b.SealAt(0)
	refuse(b, 0, 0)
	b = NewBuffer()
	if got, ok := b.SealWithLoss(0, 0); !ok || got != (BufferStatus{Sealed: true, FinalKnown: true, FinalLossKnown: true}) {
		t.Fatal("confirmed zero confused with a missing report", got)
	}
	b = NewBuffer()
	b.ReportLoss(math.MaxUint64 - 2)
	b.DrainInterval()
	if got, ok := b.SealWithLoss(1, math.MaxUint64); !ok || !got.Saturated || !got.Degraded {
		t.Fatal("saturation lost", got)
	}
	if _, last := b.DrainInterval(); last.ProducerDrops != 2 || last.SequenceGaps != 1 {
		t.Fatal("saturated delta wrapped", last)
	}
}

func TestSealWithLossConcurrentDrain(t *testing.T) {
	for range 32 {
		b := NewBuffer()
		alias := *b
		var first Interval
		var a, c bool
		var wg sync.WaitGroup
		wg.Go(func() { _, a = b.SealWithLoss(7, 2) })
		wg.Go(func() { _, c = alias.SealWithLoss(7, 5) })
		wg.Go(func() { _, first = b.DrainInterval() })
		wg.Wait()
		_, last := b.DrainInterval()
		want := uint64(2)
		if c {
			want = 5
		}
		if a == c || !last.Current.FinalLossKnown || last.Current.ProducerDrops != want ||
			last.Current.SequenceGaps != 7 || first.SequenceGaps+last.SequenceGaps != 7 ||
			first.ProducerDrops+last.ProducerDrops != want ||
			(first.SequenceGaps == 0) != (first.ProducerDrops == 0) {
			t.Fatal("split report or conflicting totals", first, last)
		}
	}
}
