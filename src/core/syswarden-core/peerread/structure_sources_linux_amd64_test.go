package peerread

import (
	"slices"
	"testing"
	"time"
)

func TestStructureSourcesKeepGapsInFleetOrder(t *testing.T) {
	b := NewSyntheticStructureBatch(t, "")
	now := b.View.AssessedAt()
	check := func(want ...string) {
		t.Helper()
		at, end, got, err := b.Reader.StructureSources(b.Rows, b.View, b.Revision, b.Samples, now.Add(5*time.Second))
		if want == nil {
			if err != ErrAuthority || got != nil || !at.IsZero() || !end.IsZero() {
				t.Fatal("invalid batch disclosed report origins")
			}
			return
		}
		if err != nil || !at.Equal(now) || !end.Equal(now.Add(5*time.Second)) || !slices.Equal(got, want) {
			t.Fatal("wrong origins or window", got, at, end, err)
		}
	}
	check("Supplied", "No report", "Supplied")
	b.Samples[0] = StructureSample{Identity: b.Samples[0].Identity}
	check("No receipt", "No report", "Supplied")
	next := read(t, b.Reader, 3)
	check()
	b.Rows = next
	check()
	b.Samples[2] = StructureSample{Identity: b.Samples[2].Identity}
	check("Cached only", "No report", "Cached only")
	b.store.head[0] ^= 1
	check()
}
