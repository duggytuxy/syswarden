package alertview

import (
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestStructureLayerReviewKeepsPolicyAndRefreshSeparate(t *testing.T) {
	now := time.UnixMilli(1800000000000).UTC()
	c, fleet, inputs := topologySelection(t, 5, now)
	c.IncludeForward, c.IncludeDeclared = true, true
	for i := range 4 {
		r := v5.NativeDeclared{Schema: v5.NativeDeclaredSchema, Scope: v5.NativeDeclaredScope, CapturedUnixMS: now.UnixMilli(),
			Generation: 1, Input: "matched", Ingress: "matched", Forward: "matched", Declared: "matched"}
		c.Pins[i].EarliestUnixMS = now.UnixMilli()
		switch i {
		case 0:
			r.Forward, r.Declared = "mismatch", "unknown"
		case 1:
			r.Input, r.Forward, r.Declared = "missing", "missing", "missing"
		case 2:
			r.Forward = "mismatch"
			c.Pins[i].EarliestUnixMS -= v5.NativeTopologyLifetime.Milliseconds()
		}
		wire, err := v5.EncodeNativeDeclared(r)
		if err != nil {
			t.Fatal(err)
		}
		inputs[i].Wire, c.Pins[i].Digest = wire, sha256.Sum256(wire)
	}
	got, err := InspectStructure(c, fleet, inputs, true)
	if err != nil || len(got.Affected) != 4 || got.Refresh != 3 || !got.RecheckAt.Equal(now.Add(v5.NativeTopologyLifetime)) {
		t.Fatal("review lost its node totals or review deadline", err)
	}
	for i, want := range [][]LayerFinding{
		{{2, "missing"}, {3, "stale"}, {5, "unknown"}},
		{{3, "stale"}, {5, "unknown"}},
		{{1, "mismatch"}, {2, "missing"}, {3, "stale"}, {5, "unknown"}},
		{{1, "unknown"}, {2, "missing"}, {3, "stale"}, {5, "unknown"}},
	} {
		layer := got.ByLayer[i]
		if !slices.Equal(layer.Positions, want) || layer.Differences != []int{1, 0, 2, 1}[i] ||
			layer.Refresh+layer.Differences != len(want) || layer.Compare == "" {
			t.Fatal("incorrect work for layer", i, layer)
		}
	}
	for _, allow := range []bool{false, true} {
		if allow {
			inputs[3].Wire[0] ^= 1
		}
		out, err := InspectStructure(c, fleet, inputs, allow)
		if err == nil || out.Affected != nil || out.Total != 0 {
			t.Fatal("invalid inspection released a partial selection")
		}
		for _, layer := range out.ByLayer {
			if layer.Positions != nil || layer.Differences != 0 || layer.Refresh != 0 {
				t.Fatal("layer findings escaped an invalid inspection")
			}
		}
	}
}
