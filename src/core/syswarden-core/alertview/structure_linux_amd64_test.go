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

func TestStructureInspectionKeepsIncompleteLayersAlongsideLoss(t *testing.T) {
	now := time.UnixMilli(1800000000000).UTC()
	c, fleet, inputs := topologySelection(t, 6, now)
	c.IncludeForward, c.IncludeDeclared = true, true
	for i := range 5 {
		r := v5.NativeDeclared{Schema: v5.NativeDeclaredSchema, Scope: v5.NativeDeclaredScope, CapturedUnixMS: now.UnixMilli(),
			Generation: 1, Input: "matched", Ingress: "matched", Forward: "matched", Declared: "matched"}
		c.Pins[i].EarliestUnixMS = now.UnixMilli()
		switch i {
		case 1:
			r.Ingress, r.Declared = "missing", "unknown"
		case 2:
			r.Forward = "mismatch"
		case 3:
			c.Pins[i].EarliestUnixMS -= v5.NativeTopologyLifetime.Milliseconds()
		case 4:
			r.Generation, r.Input, r.Ingress, r.Forward, r.Declared = 0, "unknown", "unknown", "unknown", "unknown"
		}
		wire, err := v5.EncodeNativeDeclared(r)
		if err != nil {
			t.Fatal(err)
		}
		inputs[i].Wire = wire
		c.Pins[i].Digest = sha256.Sum256(wire)
	}
	summary, err := SummarizeStructure(c, fleet, inputs)
	if err != nil {
		t.Fatal(err)
	}
	got, err := InspectStructure(c, fleet, inputs, true)
	if err != nil || got.StructureSummary != summary || got.Refresh != 4 || len(got.Affected) != 5 ||
		got.Affected[0] != (StructureCheck{2, "matched", "missing", "matched", "unknown", true, true}) ||
		got.Affected[1] != (StructureCheck{3, "matched", "matched", "mismatch", "matched", true, false}) {
		t.Fatal("lost overlapping findings", got, err)
	}
	for i, state := range []string{"stale", "unknown", "unknown"} {
		if got.Affected[i+2] != (StructureCheck{i + 4, state, state, state, state, false, true}) {
			t.Fatal("stale or absent receipt exposed an old result")
		}
	}
	for _, allow := range []bool{false, true} {
		if allow {
			// A matched node is still part of the authorized selection.
			inputs[0].Wire[0] = '!'
		}
		got, err := InspectStructure(c, fleet, inputs, allow)
		if err == nil || got.Affected != nil || got.Refresh != 0 || got.StructureSummary != (StructureSummary{}) {
			t.Fatal("invalid inspection disclosed rows or counts")
		}
	}
}
