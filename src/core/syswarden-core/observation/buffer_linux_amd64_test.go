package observation

import (
	"math"
	"testing"
)

func TestBufferInvalidOffers(t *testing.T) {
	b := NewBuffer()
	if got := b.Status(); got != (BufferStatus{}) || b.Drain() != nil {
		t.Fatalf("unexpected initial state %+v", got)
	}
	for _, sample := range []Sample{{0, Process}, {1, 0}, {1, 4}, {1, 255}} {
		if b.Offer(sample) {
			t.Fatalf("accepted invalid sample %+v", sample)
		}
	}
	valid := []Sample{{1, Process}, {2, File}, {3, Authentication}}
	for _, sample := range valid {
		if !b.Offer(sample) {
			t.Fatalf("rejected valid sample %+v", sample)
		}
	}
	if b.Offer(valid[2]) || b.Offer(valid[0]) {
		t.Fatal("accepted duplicate or backwards sequence")
	}
	got := b.Drain()
	if len(got) != len(valid) {
		t.Fatalf("unexpected drain length %d", len(got))
	}
	for i, sample := range valid {
		if got[i] != sample {
			t.Fatalf("drained %+v, want %+v", got[i], sample)
		}
	}
	want := BufferStatus{LastSequence: 3, Consumed: 3, Invalid: 6, Degraded: true}
	if got := b.Status(); got != want {
		t.Fatalf("status %+v, want %+v", got, want)
	}
}

func TestBufferFullPreservesFIFOAcrossWrap(t *testing.T) {
	b := NewBuffer()
	for seq := uint64(1); seq <= 256; seq++ {
		if !b.Offer(Sample{seq, File}) {
			t.Fatalf("rejected sequence %d", seq)
		}
	}
	if b.Status().Degraded || b.Offer(Sample{257, File}) {
		t.Fatal("capacity alone should be healthy and the next offer should fail")
	}
	want := BufferStatus{Pending: 256, LastSequence: 257, DroppedFull: 1, Degraded: true}
	if got := b.Status(); got != want {
		t.Fatalf("full status %+v, want %+v", got, want)
	}

	checkBatch := func(first uint64) []Sample {
		t.Helper()
		batch := b.Drain()
		if len(batch) != 32 {
			t.Fatalf("drained %d samples, want 32", len(batch))
		}
		for i, sample := range batch {
			if sample != (Sample{first + uint64(i), File}) {
				t.Fatalf("unexpected sample %+v at offset %d from %d", sample, i, first)
			}
		}
		return batch
	}
	first := checkBatch(1)
	for seq := uint64(258); seq <= 289; seq++ {
		if !b.Offer(Sample{seq, File}) {
			t.Fatalf("rejected sequence %d after drain", seq)
		}
	}
	if first[0].Sequence != 1 {
		t.Fatal("reusing buffer storage mutated a previous batch")
	}
	first[0] = Sample{}
	for seq := uint64(33); seq <= 225; seq += 32 {
		checkBatch(seq)
	}
	checkBatch(258)
	want = BufferStatus{LastSequence: 289, Consumed: 288, DroppedFull: 1, Degraded: true}
	if got := b.Status(); got != want || b.Drain() != nil {
		t.Fatalf("drained status %+v, want %+v", got, want)
	}
}

func TestBufferGapAndProducerSignalsStayIndependent(t *testing.T) {
	b := NewBuffer()
	b.ReportLoss(0)
	if b.Status().Degraded {
		t.Fatal("zero loss degraded the stream")
	}
	b.ReportLoss(2)
	if !b.Status().Degraded || !b.Offer(Sample{3, Process}) || !b.Offer(Sample{6, File}) {
		t.Fatal("unexpected state after reported loss")
	}
	b.ReportLoss(2)
	want := BufferStatus{Pending: 2, LastSequence: 6, SequenceGaps: 4, ProducerDrops: 4, Degraded: true}
	if got := b.Status(); got != want {
		t.Fatalf("status %+v, want %+v", got, want)
	}
}

func TestBufferSaturation(t *testing.T) {
	b := NewBuffer()
	b.ReportLoss(math.MaxUint64 - 1)
	if b.Status().Saturated {
		t.Fatal("premature saturation")
	}
	b.ReportLoss(2)
	b.ReportLoss(1)
	want := BufferStatus{ProducerDrops: math.MaxUint64, Saturated: true, Degraded: true}
	if got := b.Status(); got != want {
		t.Fatalf("loss overflow %+v, want %+v", got, want)
	}

	b = NewBuffer()
	if !b.Offer(Sample{math.MaxUint64, Process}) || b.Offer(Sample{1, Process}) {
		t.Fatal("sequence boundary was handled incorrectly")
	}
	want = BufferStatus{
		Pending: 1, LastSequence: math.MaxUint64, SequenceGaps: math.MaxUint64 - 1,
		Invalid: 1, Saturated: true, Degraded: true,
	}
	if got := b.Status(); got != want {
		t.Fatalf("sequence overflow %+v, want %+v", got, want)
	}
}

func TestBufferClose(t *testing.T) {
	checkFrozen := func(b *Buffer, want BufferStatus) {
		t.Helper()
		b.Close()
		b.ReportLoss(5)
		if b.Offer(Sample{3, Process}) || b.Drain() != nil {
			t.Fatal("closed stream accepted or returned samples")
		}
		if got := b.Status(); got != want {
			t.Fatalf("closed status %+v, want %+v", got, want)
		}
	}
	checkFrozen(nil, BufferStatus{Closed: true, Degraded: true})
	checkFrozen(&Buffer{}, BufferStatus{Closed: true, Degraded: true})
	checkFrozen(NewBuffer(), BufferStatus{Closed: true})

	b := NewBuffer()
	alias := *b
	if !b.Offer(Sample{1, File}) || !alias.Offer(Sample{2, Authentication}) {
		t.Fatal("failed to populate shared stream")
	}
	alias.Close()
	want := BufferStatus{LastSequence: 2, DiscardedOnClose: 2, Closed: true, Degraded: true}
	checkFrozen(b, want)
	checkFrozen(&alias, want)
}

func TestBufferConcurrentAccess(t *testing.T) {
	b := NewBuffer()
	alias := *b
	done := make(chan struct{})
	go func() {
		defer close(done)
		for seq := uint64(1); seq <= 512; seq++ {
			alias.Offer(Sample{seq, Process})
		}
	}()
	for i := 0; i < 32; i++ {
		b.Drain()
		b.ReportLoss(1)
		st := b.Status()
		if st.LastSequence != st.Pending+st.Consumed+st.DroppedFull {
			t.Errorf("inconsistent snapshot %+v", st)
		}
	}
	<-done
	b.Close()
	st := alias.Status()
	if !st.Closed || st.Pending != 0 || st.LastSequence != 512 || st.ProducerDrops != 32 ||
		st.Consumed+st.DiscardedOnClose+st.DroppedFull != 512 || st.SequenceGaps != 0 || st.Invalid != 0 {
		t.Fatalf("inconsistent final accounting %+v", st)
	}
}

func TestDrainWithStatusPreservesIndependentLoss(t *testing.T) {
	for _, b := range []*Buffer{nil, {}} {
		if batch, status := b.DrainWithStatus(); batch != nil || status != b.Status() || !status.Closed {
			t.Fatal("invalid buffer reported a live batch")
		}
	}
	b := NewBuffer()
	for i := uint64(2); i <= BufferCapacity+2; i++ {
		b.Offer(Sample{i, File})
	}
	b.ReportLoss(1)
	batch, status := b.DrainWithStatus()
	if len(batch) != DrainLimit || status != b.Status() || status.Pending != BufferCapacity-DrainLimit ||
		status.Consumed != DrainLimit || status.DroppedFull != 1 || status.SequenceGaps != 1 ||
		status.ProducerDrops != 1 || !status.Degraded {
		t.Fatalf("batch and loss counters disagree: %+v", status)
	}
	b.Close()
	if rest, final := b.DrainWithStatus(); rest != nil || !final.Closed || final != b.Status() ||
		final.DiscardedOnClose != status.Pending || status.Closed || batch[0].Sequence != 2 {
		t.Fatal("close changed an earlier batch or lost discard evidence")
	}
}

func TestDrainWithStatusConcurrentReaders(t *testing.T) {
	b := NewBuffer()
	for seq := uint64(1); seq <= BufferCapacity; seq++ {
		b.Offer(Sample{seq, Authentication})
	}
	ready := make(chan struct{})
	done := make(chan uint64, BufferCapacity/DrainLimit)
	for range BufferCapacity / DrainLimit {
		go func() {
			<-ready
			batch, st := b.DrainWithStatus()
			if len(batch) != DrainLimit || batch[DrainLimit-1].Sequence != st.Consumed ||
				st.Pending+st.Consumed != BufferCapacity || st.Degraded {
				t.Errorf("inconsistent read %+v", st)
			}
			done <- st.Consumed
		}()
	}
	close(ready)
	seen := map[uint64]bool{}
	for range BufferCapacity / DrainLimit {
		seen[<-done] = true
	}
	if len(seen) != BufferCapacity/DrainLimit || b.Status().Pending != 0 {
		t.Fatal("readers shared a consumption snapshot")
	}
}
