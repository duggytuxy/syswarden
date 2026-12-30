package peerread

import (
	"context"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestStructureChecksKeepAcquisitionFailuresSeparate(t *testing.T) {
	b := NewSyntheticStructureBatch(t, "")
	end := b.View.AssessedAt().Add(5 * time.Second)
	for i, sample := range b.Samples {
		b.Samples[i] = StructureSample{Identity: sample.Identity}
	}
	// The first and last members have an old observation in cache. A
	// repeated selection, a busy reader and a timeout are independent.
	b.Reader.running[b.Samples[1].Identity] = true
	b.Reader.fetch = func(ctx context.Context, id v5.NodeIdentity) (Report, error) {
		if id == b.Samples[0].Identity {
			return Report{}, context.DeadlineExceeded
		}
		return b.f.fetch(ctx, id)
	}
	rows := read(t, b.Reader, 3)
	check := func(allow bool) ([]StructureFollowUp, error) {
		t.Helper()
		at, until, out, err := b.Reader.StructureFollowUps(rows, b.View, b.Revision, b.Samples, end, allow, true)
		if err == nil && (!at.Equal(b.View.AssessedAt()) || !until.Equal(end)) {
			t.Fatal("collector advice changed the review window")
		}
		return out, err
	}
	if advice, err := check(false); advice != nil || err != ErrAuthority {
		t.Fatal("timing permission disclosed a collector check")
	}
	advice, err := check(true)
	if err != nil || len(advice) != 3 {
		t.Fatal("lost the independent acquisition results", err)
	}
	for i, want := range []struct{ source, check string }{
		{"Cached only", "collection deadline and queue"},
		{"No report", "outstanding collector reads"},
		{"Cached only", "report sequence and replay history"},
	} {
		got := advice[i]
		if got.StructureTimeline != (StructureTimeline{Source: want.source}) || !strings.Contains(got.Check, want.check) {
			t.Fatal("misleading acquisition advice or disclosure of a cached time", i)
		}
	}
	b.store.head[0] ^= 1
	if advice, err := check(true); advice != nil || err != ErrAuthority {
		t.Fatal("advice survived loss of recorded custody")
	}
}
