package alertview

import (
	"crypto/sha256"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestStructureSummaryCountsEachPeerOnce(t *testing.T) {
	now := time.UnixMilli(1800000000000).UTC()
	c, f, in := topologySelection(t, 7, now)
	c.IncludeForward, c.IncludeDeclared = true, true
	for i, layers := range [][4]string{
		{"matched", "matched", "matched", "matched"},
		{"missing", "matched", "missing", "missing"},
		{"matched", "matched", "mismatch", "unknown"},
		{"matched", "matched", "unknown", "matched"},
		{"unknown", "unknown", "unknown", "unknown"},
		{"matched", "matched", "matched", "matched"},
	} {
		r := v5.NativeDeclared{Schema: v5.NativeDeclaredSchema, Scope: v5.NativeDeclaredScope, CapturedUnixMS: now.UnixMilli(), Generation: 1,
			Input: layers[0], Ingress: layers[1], Forward: layers[2], Declared: layers[3]}
		if i == 4 {
			r.Generation = 0
		}
		wire, err := v5.EncodeNativeDeclared(r)
		if err != nil {
			t.Fatal(err)
		}
		in[i].Wire = wire
		c.Pins[i].Digest = sha256.Sum256(wire)
		c.Pins[i].EarliestUnixMS = now.UnixMilli() - int64(i)*6000
	}
	got, err := SummarizeStructure(c, f, in)
	want := StructureSummary{
		Total: 7, RecheckAt: now.Add(6 * time.Second),
		Nodes:    StructureCounts{Matched: 1, Missing: 1, Mismatch: 1, Unknown: 3, Stale: 1},
		Input:    StructureCounts{Matched: 3, Missing: 1, Unknown: 2, Stale: 1},
		Ingress:  StructureCounts{Matched: 4, Unknown: 2, Stale: 1},
		Forward:  StructureCounts{Matched: 1, Missing: 1, Mismatch: 1, Unknown: 3, Stale: 1},
		Declared: StructureCounts{Matched: 2, Missing: 1, Unknown: 3, Stale: 1},
	}
	if err != nil || got != want {
		t.Fatal("wrong node or layer counts", got, err)
	}
	c.ValidUntil = now.Add(time.Second)
	if got, err := SummarizeStructure(c, f, in); err != nil || got.RecheckAt != c.ValidUntil {
		t.Fatal("summary outlived viewer")
	}
	refuse := func() {
		t.Helper()
		if got, err := SummarizeStructure(c, f, in); err == nil || got != (StructureSummary{}) {
			t.Fatal("invalid selection released counts", got)
		}
	}
	c.IncludeForward = false
	refuse()
	c.IncludeForward, c.IncludeDeclared = true, false
	refuse()
	c.IncludeDeclared = true
	c.Pins[0].EarliestUnixMS = now.UnixMilli() + 1
	refuse()
	c.Pins[0].EarliestUnixMS = now.UnixMilli()
	in[5].Wire[0] = '!'
	refuse()
}
