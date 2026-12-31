package alertview

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func TestLayerDifferencesSeparateMissingComponentsFromMismatches(t *testing.T) {
	c, fleet, inputs := layerCoverageSelection(t)
	receipt, err := v5.DecodeNativeDeclared(inputs[0].Wire)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Ingress = "missing"
	inputs[0].Wire, err = v5.EncodeNativeDeclared(receipt)
	if err != nil {
		t.Fatal(err)
	}
	c.Pins[0].Digest = sha256.Sum256(inputs[0].Wire)
	got, err := InspectStructure(c, fleet, inputs, true)
	if err != nil || len(got.ByPosition) != 5 || got.Nodes.Missing != 2 || !got.RecheckAt.Equal(c.ValidUntil) {
		t.Fatal("changed the original counts or review deadline", err)
	}
	mixed := got.ByPosition[1]
	if !slices.Equal(mixed.Missing, []string{"Ingress"}) || !slices.Equal(mixed.Mismatch, []string{"Forwarding"}) ||
		!slices.Equal(mixed.Refresh, []string{"Declared rules"}) || !slices.Equal(mixed.Compare, []string{"Ingress", "Forwarding"}) {
		t.Fatal("a missing component hid a mismatch or an unknown check")
	}
	if !slices.Equal(got.ByPosition[2].Missing, []string{"Input", "Forwarding", "Declared rules"}) {
		t.Fatal("lost the shared table dependency")
	}
	for pos, step := range got.ByPosition {
		if len(step.Missing)+len(step.Mismatch) != len(step.Compare) || pos > 2 && len(step.Compare) != 0 {
			t.Fatal("an expired, inconclusive or absent sample supplied a difference")
		}
		if raw, err := json.Marshal(step); err != nil || string(raw) != "{}" {
			t.Fatal("private findings serialized")
		}
	}
	for _, allow := range []bool{false, true} {
		if allow {
			c.Pins[4].Digest[0] ^= 1
		}
		if out, err := InspectStructure(c, fleet, inputs, allow); err == nil || out.ByPosition != nil || out.Total != 0 {
			t.Fatal("unapproved selection disclosed a partial comparison")
		}
	}
}
