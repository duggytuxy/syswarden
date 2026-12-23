// Package observation evaluates optional audit prerequisites and bounded
// synthetic metadata without loading a sensor or changing policy.
package observation

import (
	"math"
	"sync"
)

const (
	// BufferCapacity limits the number of pending samples.
	BufferCapacity = 256
	// DrainLimit bounds the work and allocation of a single drain.
	DrainLimit = 32
)

// Kind identifies a synthetic observation category.
type Kind uint8

const (
	Process Kind = iota + 1
	File
	Authentication
)

// Sample carries only a stream position and a category.
type Sample struct {
	Sequence uint64
	Kind     Kind
}

// BufferStatus describes one stream since creation. SequenceGaps counts missing
// positions starting at 1 through LastSequence, or through FinalSequence
// when FinalKnown. ProducerDrops is independently reported and can explain
// the same gaps. The two signals must never be added together.
type BufferStatus struct {
	Pending          uint64
	LastSequence     uint64 // Last valid offer, including a full queue refusal.
	FinalSequence    uint64 // Inclusive producer cutoff, only when FinalKnown.
	FinalKnown       bool
	FinalLossKnown   bool // ProducerDrops includes the producer's final total.
	SequenceGaps     uint64
	ProducerDrops    uint64
	DroppedFull      uint64
	Invalid          uint64
	Consumed         uint64
	DiscardedOnClose uint64
	Saturated        bool // A counter or the sequence has reached its limit.
	Sealed           bool // Input stopped. Queued samples can still be drained.
	Closed           bool
	Degraded         bool // Sticky for loss, invalid input or saturation.
}

func (s *BufferStatus) add(counter *uint64, n uint64) {
	if n >= math.MaxUint64-*counter {
		*counter = math.MaxUint64
		s.Saturated = true
		return
	}
	*counter += n
}

// Buffer is a concurrent FIFO. Copies share the same stream and lifetime.
// A nil or zero-value Buffer behaves as a closed, degraded stream.
type Buffer struct {
	state *bufferState
}

type bufferState struct {
	mu       sync.Mutex
	samples  [BufferCapacity]Sample
	head     uint64
	status   BufferStatus
	previous BufferStatus
}

// NewBuffer creates an empty stream expecting sequence 1.
func NewBuffer() *Buffer {
	return &Buffer{state: &bufferState{}}
}

// lockOpen returns a locked stream or nil if no mutation is possible.
func (b *Buffer) lockOpen() *bufferState {
	if b == nil || b.state == nil {
		return nil
	}
	s := b.state
	s.mu.Lock()
	if s.status.Closed {
		s.mu.Unlock()
		return nil
	}
	return s
}

// Seal stops input, including loss reports, while preserving pending samples.
// Stop the producer and report its final losses first. Copies share the seal.
// The returned counts describe the exact cutoff, even with concurrent drains.
func (b *Buffer) Seal() BufferStatus {
	status, _ := b.seal(nil, nil)
	return status
}

// SealAt also accounts for missing positions after the last valid offer.
// Use the stopped producer's final sequence, zero for an empty stream.
// A stale cutoff, a conflicting or unnumbered seal, or a closed stream
// returns false without changing the stream. Check the result before drain.
func (b *Buffer) SealAt(final uint64) (BufferStatus, bool) {
	return b.seal(&final, nil)
}

// SealWithLoss records the stopped producer's final sequence and cumulative
// drop count together. The count includes all ReportLoss increments. A
// regressing count or sequence, different prior seal or closed stream leaves
// the counters unchanged. Repeating an identical cutoff is safe until close.
func (b *Buffer) SealWithLoss(final, totalDrops uint64) (BufferStatus, bool) {
	return b.seal(&final, &totalDrops)
}

func (b *Buffer) seal(final, totalDrops *uint64) (BufferStatus, bool) {
	if b == nil || b.state == nil {
		return BufferStatus{Closed: true, Degraded: true}, false
	}
	s := b.state
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &s.status
	if st.Closed || st.Sealed {
		sameSequence := final == nil || st.FinalKnown && st.FinalSequence == *final
		sameLoss := totalDrops == nil || st.FinalLossKnown && st.ProducerDrops == *totalDrops
		return st.snapshot(), !st.Closed && sameSequence && sameLoss
	}
	if final != nil && *final < st.LastSequence || totalDrops != nil && *totalDrops < st.ProducerDrops {
		return st.snapshot(), false
	}
	if totalDrops != nil {
		st.FinalLossKnown = true
		st.add(&st.ProducerDrops, *totalDrops-st.ProducerDrops)
	}
	if final != nil {
		st.FinalKnown, st.FinalSequence = true, *final
		st.add(&st.SequenceGaps, *final-st.LastSequence)
		if *final == math.MaxUint64 {
			st.Saturated = true
		}
	}
	st.Sealed = true
	return st.snapshot(), true
}

// Offer appends a valid sample if space permits. Invalid offers leave the
// sequence unchanged. A full stream preserves queued samples and advances
// its sequence so that the rejection cannot also become a sequence gap.
func (b *Buffer) Offer(sample Sample) bool {
	s := b.lockOpen()
	if s == nil {
		return false
	}
	defer s.mu.Unlock()

	st := &s.status
	if st.Sealed {
		return false
	}
	if sample.Sequence <= st.LastSequence || sample.Kind < Process || sample.Kind > Authentication {
		st.add(&st.Invalid, 1)
		return false
	}
	st.add(&st.SequenceGaps, sample.Sequence-st.LastSequence-1)
	st.LastSequence = sample.Sequence
	if sample.Sequence == math.MaxUint64 {
		st.Saturated = true
	}
	if st.Pending == BufferCapacity {
		st.add(&st.DroppedFull, 1)
		return false
	}
	s.samples[(s.head+st.Pending)%BufferCapacity] = sample
	st.Pending++
	return true
}

// ReportLoss records producer-reported drops without changing stream position.
func (b *Buffer) ReportLoss(n uint64) {
	s := b.lockOpen()
	if s == nil {
		return
	}
	defer s.mu.Unlock()
	if s.status.Sealed {
		return
	}
	s.status.add(&s.status.ProducerDrops, n)
}

// Drain returns up to DrainLimit oldest samples in caller-owned storage.
func (b *Buffer) Drain() []Sample {
	batch, _ := b.DrainWithStatus()
	return batch
}

// DrainWithStatus returns a private batch and the cumulative counters at the
// same instant, including the consumption of that batch. A producer can
// report loss immediately afterwards. Never infer a gap-free interval from
// two independently timed calls to Drain and Status.
func (b *Buffer) DrainWithStatus() ([]Sample, BufferStatus) {
	if b == nil || b.state == nil {
		return nil, BufferStatus{Closed: true, Degraded: true}
	}
	s := b.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.drainLocked()
}

// Interval describes changes since the subscription's previous read,
// initially since stream creation. The deltas refer to reporting time,
// not necessarily to the samples returned. Sequence gaps and producer
// drops can overlap. Saturation makes all deltas lower bounds.
type Interval struct {
	Current           BufferStatus
	SequenceGaps      uint64
	ProducerDrops     uint64
	DroppedFull       uint64
	Invalid           uint64
	DiscardedOnClose  uint64
	ConsumedElsewhere uint64
}

// DrainInterval is a single shared subscription, including across Buffer
// copies. Ordinary drains do not reset its baseline. Report every interval,
// even when no samples are returned. Current.Degraded remains sticky.
func (b *Buffer) DrainInterval() ([]Sample, Interval) {
	if b == nil || b.state == nil {
		return nil, Interval{Current: BufferStatus{Closed: true, Degraded: true}}
	}
	s := b.state
	s.mu.Lock()
	defer s.mu.Unlock()
	change := changesSince(s.previous, s.status)
	samples, now := s.drainLocked()
	s.previous = now
	change.Current = now
	return samples, change
}

// Calculate the changes before consuming any samples for this subscription.
func changesSince(last, now BufferStatus) Interval {
	return Interval{
		SequenceGaps:      now.SequenceGaps - last.SequenceGaps,
		ProducerDrops:     now.ProducerDrops - last.ProducerDrops,
		DroppedFull:       now.DroppedFull - last.DroppedFull,
		Invalid:           now.Invalid - last.Invalid,
		DiscardedOnClose:  now.DiscardedOnClose - last.DiscardedOnClose,
		ConsumedElsewhere: now.Consumed - last.Consumed,
	}
}

func (s *bufferState) drainLocked() ([]Sample, BufferStatus) {
	n := min(DrainLimit, s.status.Pending)
	if s.status.Closed || n == 0 {
		return nil, s.status.snapshot()
	}
	out := make([]Sample, n)
	for i := range out {
		out[i] = s.samples[s.head]
		s.samples[s.head] = Sample{}
		s.head = (s.head + 1) % BufferCapacity
	}
	s.status.Pending -= n
	s.status.add(&s.status.Consumed, n)
	return out, s.status.snapshot()
}

// Status returns a consistent snapshot, including after Close.
func (b *Buffer) Status() BufferStatus {
	if b == nil || b.state == nil {
		return BufferStatus{Closed: true, Degraded: true}
	}
	s := b.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status.snapshot()
}

func (st BufferStatus) snapshot() BufferStatus {
	st.Degraded = st.Saturated || st.SequenceGaps != 0 || st.ProducerDrops != 0 ||
		st.DroppedFull != 0 || st.Invalid != 0 || st.DiscardedOnClose != 0
	return st
}

// Close discards pending samples and freezes the counters. It is idempotent.
func (b *Buffer) Close() {
	s := b.lockOpen()
	if s == nil {
		return
	}
	defer s.mu.Unlock()
	clear(s.samples[:])
	s.status.add(&s.status.DiscardedOnClose, s.status.Pending)
	s.status.Pending = 0
	s.status.Closed = true
}
