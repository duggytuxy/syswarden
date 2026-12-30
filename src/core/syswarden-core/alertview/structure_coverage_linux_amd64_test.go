package alertview

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func layerCoverageSelection(t *testing.T) (TopologyRead, v5.FleetStateView, []TopologyInput) {
	t.Helper()
	now := time.UnixMilli(1800000000000).UTC()
	c, fleet, inputs := topologySelection(t, 6, now)
	c.IncludeForward, c.IncludeDeclared = true, true
	for i := range 5 {
		r := v5.NativeDeclared{Schema: v5.NativeDeclaredSchema, Scope: v5.NativeDeclaredScope, CapturedUnixMS: now.UnixMilli(),
			Generation: 1, Input: "matched", Ingress: "matched", Forward: "matched", Declared: "matched"}
		c.Pins[i].EarliestUnixMS = now.UnixMilli()
		switch i {
		case 0:
			r.Forward, r.Declared = "mismatch", "unknown"
		case 1:
			r.Input, r.Forward, r.Declared = "missing", "missing", "missing"
		case 2:
			r.Ingress = "missing"
			c.Pins[i].EarliestUnixMS -= v5.NativeTopologyLifetime.Milliseconds()
		case 3:
			r.Generation, r.Input, r.Ingress, r.Forward, r.Declared = 0, "unknown", "unknown", "unknown", "unknown"
		}
		wire, err := v5.EncodeNativeDeclared(r)
		if err != nil {
			t.Fatal(err)
		}
		inputs[i].Wire, c.Pins[i].Digest = wire, sha256.Sum256(wire)
	}
	c.ValidUntil = now.Add(2 * time.Second)
	return c, fleet, inputs
}

func TestLayerCoverageDistinguishesAbsentExpiredAndInconclusive(t *testing.T) {
	c, fleet, inputs := layerCoverageSelection(t)
	got, err := InspectStructure(c, fleet, inputs, true)
	if err != nil || got.Total != 6 || got.Refresh != 4 || !got.RecheckAt.Equal(c.ValidUntil) {
		t.Fatal("selection or deadline changed", err)
	}
	for i, layer := range got.ByLayer {
		if layer.Assessed != []int{3, 3, 3, 2}[i] || layer.Differences != []int{1, 0, 2, 1}[i] ||
			layer.Absent != 1 || layer.Expired != 1 || layer.Inconclusive != []int{1, 1, 1, 2}[i] ||
			layer.Assessed+layer.Refresh != got.Total || layer.Refresh != layer.Inconclusive+layer.Expired+layer.Absent {
			t.Fatal("wrong layer partition", layer)
		}
		if raw, err := json.Marshal(layer); err != nil || string(raw) != "{}" {
			t.Fatal("private coverage serialized")
		}
	}
	for _, allow := range []bool{false, true} {
		if allow {
			inputs[4].Wire[0] ^= 1
		}
		read, err := InspectStructure(c, fleet, inputs, allow)
		if err == nil || read.Total != 0 || !read.RecheckAt.IsZero() {
			t.Fatal("unapproved coverage released")
		}
		for _, layer := range read.ByLayer {
			if layer.Assessed+layer.Inconclusive+layer.Expired+layer.Absent != 0 {
				t.Fatal("partial coverage escaped")
			}
		}
	}
}

func TestRefreshReasonKeepsEachFirewallGapAtOnePosition(t *testing.T) {
	c, fleet, inputs := layerCoverageSelection(t)
	result, err := InspectStructure(c, fleet, inputs, true)
	if err != nil || len(result.ByPosition) != 5 || result.Refresh != 4 || !result.RecheckAt.Equal(c.ValidUntil) {
		t.Fatal("wrong number of positions or altered review window", err)
	}
	for _, test := range []struct {
		position, compare, refresh int
		reason                     string
	}{
		{1, 1, 1, "Inconclusive checks"},
		{2, 3, 0, ""},
		{3, 0, 4, "Expired receipt"},
		{4, 0, 4, "Inconclusive checks"},
		{6, 0, 4, "No receipt"},
	} {
		got, ok := result.ByPosition[test.position]
		if !ok || got.RefreshReason != test.reason || len(got.Compare) != test.compare || len(got.Refresh) != test.refresh {
			t.Fatal("wrong refresh scope", test.position, got)
		}
		if wire, err := json.Marshal(got); err != nil || string(wire) != "{}" {
			t.Fatal("private reason serialized")
		}
	}
	for _, allow := range []bool{false, true} {
		if allow {
			c.Pins[4].Digest[0] ^= 1
		}
		if got, err := InspectStructure(c, fleet, inputs, allow); err == nil || got.ByPosition != nil {
			t.Fatal("unauthorized or replaced selection disclosed a reason")
		}
	}
}
