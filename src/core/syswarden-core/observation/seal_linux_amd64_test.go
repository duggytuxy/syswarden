package observation

import (
	"sync"
	"testing"
)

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
