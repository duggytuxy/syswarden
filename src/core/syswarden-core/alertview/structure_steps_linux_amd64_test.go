package alertview

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestLayerStepsKeepMixedChecksAtOneSelectedPosition(t *testing.T) {
	now := time.UnixMilli(1800000000000).UTC()
	c, fleet, inputs := topologySelection(t, 5, now)
	c.IncludeForward, c.IncludeDeclared = true, true
	c.ValidUntil = now.Add(2 * time.Second)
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
		raw, err := v5.EncodeNativeDeclared(r)
		if err != nil {
			t.Fatal(err)
		}
		inputs[i].Wire, c.Pins[i].Digest = raw, sha256.Sum256(raw)
	}
	out, err := InspectStructure(c, fleet, inputs, true)
	if err != nil || len(out.ByPosition) != 4 || !out.RecheckAt.Equal(c.ValidUntil) {
		t.Fatal("steps changed the selected window", err)
	}
	if !slices.Equal(out.Work.Both, []int{1}) || !slices.Equal(out.Work.CompareOnly, []int{2}) ||
		!slices.Equal(out.Work.RefreshOnly, []int{3, 5}) ||
		len(out.Work.Both)+len(out.Work.CompareOnly)+len(out.Work.RefreshOnly)+out.Nodes.Matched != out.Total {
		t.Fatal("mixed findings counted twice or expired findings used for comparison")
	}
	if data, err := json.Marshal(out.Work); err != nil || string(data) != "{}" {
		t.Fatal("private task positions serialized")
	}
	all := []string{"Input", "Ingress", "Forwarding", "Declared rules"}
	for pos, want := range map[int]LayerSteps{
		1: {Compare: []string{"Forwarding"}, Refresh: []string{"Declared rules"}},
		2: {Compare: []string{"Input", "Forwarding", "Declared rules"}},
		3: {Refresh: all}, 5: {Refresh: all},
	} {
		got := out.ByPosition[pos]
		if !slices.Equal(got.Compare, want.Compare) || !slices.Equal(got.Refresh, want.Refresh) {
			t.Fatal("wrong follow-up for position", pos, got)
		}
		if data, err := json.Marshal(got); err != nil || string(data) != "{}" {
			t.Fatal("private layer steps serialized")
		}
	}
	for _, allow := range []bool{false, true} {
		if allow {
			inputs[3].Wire[0] ^= 1
		}
		got, err := InspectStructure(c, fleet, inputs, allow)
		if err == nil || got.ByPosition != nil || got.Affected != nil || got.Total != 0 ||
			got.Work.Both != nil || got.Work.CompareOnly != nil || got.Work.RefreshOnly != nil {
			t.Fatal("unapproved selection released partial steps")
		}
	}
}
