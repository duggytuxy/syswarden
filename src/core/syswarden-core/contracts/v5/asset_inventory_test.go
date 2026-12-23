package v5

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestAssetInventoryPreservesMembership(t *testing.T) {
	f := syntheticRateFleet(t, 8)
	view, err := f.Select("all")
	if err != nil {
		t.Fatal(err)
	}
	ref, err := view.Reference("review.inventory")
	if err != nil {
		t.Fatal(err)
	}
	tags := make([]AssetTag, len(view.entries))
	for i, e := range view.entries {
		tags[i] = AssetTag{e.NodeState.Identity, fmt.Sprintf("ASSET-%04d", len(tags)-i), "unknown", "unknown", "high", "low"}
	}
	got, err := view.ClassifyAssets(ref, tags)
	if err != nil || len(got.Rows()) != 8 || got.Group() != "all" || !got.AssessedAt().Equal(view.AssessedAt()) {
		t.Fatal(err)
	}
	rows := got.Rows()
	for i, r := range rows {
		e := view.entries[len(rows)-1-i]
		if r.Alias != tags[len(rows)-1-i].Alias || r.Group != e.Context.Exposure.Group || r.Report != e.NodeState.ReportState ||
			r.HostingState != e.Context.Exposure.HostingModel.State || r.Integrity != "high" || r.OS != "unknown" {
			t.Fatal("row binding lost", i)
		}
	}
	rows[0].Alias = "changed"
	slices.Reverse(tags)
	again, err := view.ClassifyAssets(ref, tags)
	if err != nil || got.Digest() != again.Digest() || !slices.Equal(got.Rows(), again.Rows()) {
		t.Fatal("mutation or order dependent result")
	}
	tags[0].OS = "AlmaLinux"
	updated, err := view.ClassifyAssets(ref, tags)
	if err != nil || updated.Digest() == got.Digest() {
		t.Fatal("new tag did not invalidate pin")
	}
	for name, edit := range map[string]func(*AssetTag){
		"identity":      func(x *AssetTag) { x.Identity = tags[1].Identity },
		"foreign epoch": func(x *AssetTag) { x.Identity.Epoch = "another.epoch" },
		"alias":         func(x *AssetTag) { x.Alias = tags[1].Alias },
		"formula":       func(x *AssetTag) { x.Alias = "=1+1" },
		"separator":     func(x *AssetTag) { x.OS = "Debian,other" },
		"newline":       func(x *AssetTag) { x.Alias += "\n" },
		"unspecified":   func(x *AssetTag) { x.Confidentiality = "" },
		"label":         func(x *AssetTag) { x.Availability = "<b>high</b>" },
		"unsupported":   func(x *AssetTag) { x.Integrity = "not-rated" },
	} {
		bad := slices.Clone(tags)
		edit(&bad[0])
		if v, err := view.ClassifyAssets(ref, bad); err == nil || v.Rows() != nil {
			t.Error(name)
		}
	}
	wrong := ref
	wrong.SHA256 = ref.SHA256[1:]
	for _, test := range []struct {
		selection RateReference
		data      []AssetTag
	}{{wrong, tags}, {ref, tags[:7]}, {ref, append(slices.Clone(tags), tags[0])}} {
		if v, err := view.ClassifyAssets(test.selection, test.data); err == nil || v.Rows() != nil {
			t.Fatal("partial selection")
		}
	}
	empty, err := f.Select("needs_classification")
	if err != nil {
		t.Fatal(err)
	}
	r, err := empty.Reference("review.empty")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := empty.ClassifyAssets(r, nil); err != nil || v.Rows() == nil || len(v.Rows()) != 0 {
		t.Fatal("empty selection", err)
	}
}

func TestAssetInventoryRejectsPlaceholderPins(t *testing.T) {
	f := syntheticRateFleet(t, 8)
	for _, key := range []string{"scope", "policy", "selection"} {
		v, err := f.Select("needs_classification")
		if err != nil {
			t.Fatal(err)
		}
		ref, err := v.Reference("review.empty")
		if err != nil {
			t.Fatal(err)
		}
		pin := map[string]*RateReference{"scope": &v.binding.NodeState.Scope, "policy": &v.binding.NodeState.Policy, "selection": &ref}[key]
		pin.SHA256 = strings.Repeat("0", 64)
		if rows, err := v.ClassifyAssets(ref, nil); err == nil || rows.Rows() != nil {
			t.Fatal(key)
		}
	}
}
