package v5_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
)

func TestAssetPageOrderAndPopulation(t *testing.T) {
	data, _, _ := assetInputs(t, fleetconsole.InventoryScreen)
	q := v5.AssetQuery{Page: 1, Size: 5, Sort: "confidentiality", Descending: true}
	var aliases []string
	for ; q.Page <= 3; q.Page++ {
		pin, err := data.QueryDigest(q)
		if err != nil {
			t.Fatal(err)
		}
		p, err := data.Page(q, pin)
		if err != nil || p.Query != q || p.Total != 12 || p.Matched != 12 || p.Pages != 3 || p.First != len(aliases)+1 ||
			p.Last != min(p.First+4, 12) || len(p.Rows) != p.Last-p.First+1 || p.Critical != 7 || p.Unassessed != 7 {
			t.Fatalf("page %d: %+v %v", q.Page, p, err)
		}
		for _, row := range p.Rows {
			aliases = append(aliases, row.Alias)
		}
		p.Rows[0] = v5.AssetRow{}
	}
	for i, n := range []int{5, 10, 1, 6, 11, 2, 7, 12, 4, 9, 3, 8} {
		if aliases[i] != fmt.Sprintf("ASSET-%04d", n) {
			t.Fatal("sort or tie order", aliases)
		}
	}
	if !slices.IsSortedFunc(data.Rows(), func(x, y v5.AssetRow) int { return strings.Compare(x.Alias, y.Alias) }) || data.Rows()[0].Alias != "ASSET-0001" {
		t.Fatal("modified original selection")
	}
	q = v5.AssetQuery{Page: 1, Size: 1, Sort: "os", AliasPrefix: "ASSET-000", OS: "Debian", Confidentiality: "moderate", Integrity: "low", Availability: "high"}
	digest, _ := data.QueryDigest(q)
	p, err := data.Page(q, digest)
	if err != nil || len(p.Rows) != 1 || p.Rows[0].Alias != "ASSET-0002" || p.Matched != 1 || p.Total != 12 {
		t.Fatal("combined filters", err)
	}
	q.Availability = "unknown"
	digest, _ = data.QueryDigest(q)
	empty, err := data.Page(q, digest)
	if err != nil || empty.Pages != 1 || empty.Matched != 0 || empty.First != 0 || empty.Last != 0 || len(empty.Rows) != 0 {
		t.Fatal("empty page", err)
	}
	q.Page++
	digest, _ = data.QueryDigest(q)
	if _, err = data.Page(q, digest); err == nil {
		t.Fatal("clamped stale page")
	}
}

func TestAssetQueryCannotBroaden(t *testing.T) {
	data, _, _ := assetInputs(t, fleetconsole.InventoryScreen)
	q := v5.AssetQuery{Page: 1, Size: 6, Sort: "alias"}
	pin, _ := data.QueryDigest(q)
	for _, change := range []func(*v5.AssetQuery){
		func(q *v5.AssetQuery) { q.Page++ }, func(q *v5.AssetQuery) { q.Size++ }, func(q *v5.AssetQuery) { q.Sort = "os" },
		func(q *v5.AssetQuery) { q.Descending = true }, func(q *v5.AssetQuery) { q.AliasPrefix = "ASSET-0" },
		func(q *v5.AssetQuery) { q.OS = "Debian" }, func(q *v5.AssetQuery) { q.Confidentiality = "unknown" },
		func(q *v5.AssetQuery) { q.Integrity = "moderate" }, func(q *v5.AssetQuery) { q.Availability = "critical" },
	} {
		other := q
		change(&other)
		if _, err := data.QueryDigest(other); err != nil {
			t.Fatal(err)
		}
		if page, err := data.Page(other, pin); err == nil || page.Total != 0 || page.Rows != nil {
			t.Fatal("reused query", other)
		}
	}
	for _, change := range []func(*v5.AssetQuery){
		func(q *v5.AssetQuery) { q.Page = 0 }, func(q *v5.AssetQuery) { q.Size = 0 }, func(q *v5.AssetQuery) { q.Size = 101 },
		func(q *v5.AssetQuery) { q.Page = int(^uint(0) >> 1) }, func(q *v5.AssetQuery) { q.Sort = "date" },
		func(q *v5.AssetQuery) { q.OS = "*" }, func(q *v5.AssetQuery) { q.AliasPrefix = "ASSET-.*" },
		func(q *v5.AssetQuery) { q.Confidentiality = "High" }, func(q *v5.AssetQuery) { q.Integrity = "none" }, func(q *v5.AssetQuery) { q.Availability = " " },
	} {
		other := q
		change(&other)
		if _, err := data.QueryDigest(other); err == nil {
			t.Fatal("invalid query accepted", other)
		}
	}
}

func TestAssetPageGrantIsScreenOnly(t *testing.T) {
	data, a, now := assetInputs(t, fleetconsole.InventoryCSV)
	q := v5.AssetQuery{Sort: "alias", Page: 2, Size: 2}
	a.Grant.Format = fleetconsole.InventoryPageScreen
	a.Grant.QuerySHA256, _ = data.QueryDigest(q)
	resolve := func() (fleetconsole.InventoryAccess, time.Time, error) { return a, now, nil }
	for _, format := range []string{fleetconsole.InventoryCSV, fleetconsole.InventoryPrint, fleetconsole.InventoryScreen, fleetconsole.InventoryPageScreen} {
		a.Grant.Format = format
		a.Grant.ExportPrint = true
		if raw, err := fleetconsole.RenderInventory(data, format, resolve); err == nil || raw != nil {
			t.Fatal("page permission escaped", format)
		}
	}
	b, err := fleetconsole.RenderInventoryPage(data, q, resolve)
	if err != nil || !strings.Contains(string(b), "Page 2 of 6") || !strings.Contains(string(b), "Rows 3 to 4 of 12") {
		t.Fatal("visible page", err)
	}
	for i, row := range data.Rows() {
		if strings.Contains(string(b), row.Alias) != (i == 2 || i == 3) {
			t.Fatal("other rows embedded", i)
		}
	}
	q.Page = 1
	if b, err := fleetconsole.RenderInventoryPage(data, q, resolve); err == nil || b != nil {
		t.Fatal("page substitution")
	}
}

func TestAssetPageRechecksAccess(t *testing.T) {
	data, a, now := assetInputs(t, fleetconsole.InventoryScreen)
	q := v5.AssetQuery{Sort: "availability", Page: 1, Size: 4, Integrity: "unknown"}
	a.Grant.Format = fleetconsole.InventoryPageScreen
	a.Grant.QuerySHA256, _ = data.QueryDigest(q)
	for _, change := range []func(*fleetconsole.InventoryAccess){
		func(v *fleetconsole.InventoryAccess) { v.Grant.QuerySHA256[0] ^= 1 },
		func(v *fleetconsole.InventoryAccess) { v.Grant.InventorySHA256[0] ^= 1 },
		func(v *fleetconsole.InventoryAccess) { v.Session.SessionSHA256[0] ^= 1 },
		func(v *fleetconsole.InventoryAccess) { v.Grant.Revoked = true },
		func(v *fleetconsole.InventoryAccess) { v.Grant.ReadImpact = false },
		func(v *fleetconsole.InventoryAccess) { v.Grant.Selection.Ref = "other" },
	} {
		for _, at := range []int{1, 2} {
			calls := 0
			raw, err := fleetconsole.RenderInventoryPage(data, q, func() (fleetconsole.InventoryAccess, time.Time, error) {
				calls++
				b := a
				if calls == at {
					change(&b)
				}
				return b, now, nil
			})
			if err != fleetconsole.ErrInventory || raw != nil || calls != at {
				t.Fatal("access change ignored", at, calls)
			}
		}
	}
}

func TestAssetPageShowsFiltersWithoutCountCards(t *testing.T) {
	data, a, now := assetInputs(t, fleetconsole.InventoryScreen)
	a.Grant.Format = fleetconsole.InventoryPageScreen
	for _, tc := range []struct {
		os, text string
		count    int
	}{{"Debian", "2 of 12 authorized assets match", 2}, {"Fedora", "No assets match this query.", 0}} {
		q := v5.AssetQuery{Page: 1, Size: 5, Sort: "os", OS: tc.os}
		a.Grant.QuerySHA256, _ = data.QueryDigest(q)
		raw, err := fleetconsole.RenderInventoryPage(data, q, func() (fleetconsole.InventoryAccess, time.Time, error) { return a, now, nil })
		html := string(raw)
		if err != nil || !strings.Contains(html, tc.text) || !strings.Contains(html, "OS "+tc.os) ||
			strings.Count(html, "<th scope=\"row\">") != tc.count || strings.Contains(html, "<dl class=\"metrics\"") ||
			strings.Contains(html, "<article") || strings.Contains(html, "<script") || strings.Contains(html, "ZgotmplZ") {
			t.Fatal("inventory provenance", tc, err)
		}
	}
}
