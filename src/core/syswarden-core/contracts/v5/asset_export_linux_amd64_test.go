package v5_test

import (
	"bytes"
	"encoding/csv"
	"slices"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
)

func TestInventoryExportBindsPageAndFormat(t *testing.T) {
	for _, format := range []string{fleetconsole.InventoryPageCSV, fleetconsole.InventoryPagePrint} {
		t.Run(format, func(t *testing.T) {
			data, a, now := assetInputs(t, format)
			q := v5.AssetQuery{Page: 2, Size: 1, Sort: "alias", OS: "Debian"}
			a.Grant.ExportCSV = format == fleetconsole.InventoryPageCSV
			a.Grant.ExportPrint = format == fleetconsole.InventoryPagePrint
			a.Grant.QuerySHA256, _ = data.QueryDigest(q)
			resolve := func() (fleetconsole.InventoryAccess, time.Time, error) { return a, now, nil }
			raw, err := fleetconsole.ExportInventoryPage(data, q, format, resolve)
			if err != nil || !bytes.Contains(raw, []byte("ASSET-0008")) || bytes.Contains(raw, []byte("ASSET-0002")) || bytes.Contains(raw, []byte("ASSET-0003")) {
				t.Fatal("wrong inventory page", err)
			}
			if a.Grant.ExportCSV {
				rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
				if err != nil || len(rows) != 2 || len(rows[0]) != 22 || rows[1][0] != "syswarden.inventory-page-csv.v1" || rows[1][15] != "asset" ||
					!slices.Equal(rows[1][16:], []string{"2", "2", "2", "2", "2", "12"}) || bytes.Count(raw, []byte("\r\n")) != 2 {
					t.Fatal("unscoped CSV", err)
				}
			} else if !strings.Contains(string(raw), "Page export") || !strings.Contains(string(raw), "Page 2 of 2") || !strings.Contains(string(raw), "Rows 2 to 2 of 2") {
				t.Fatal("unscoped print view")
			}
			reject := func(b []byte, err error) {
				t.Helper()
				if err != fleetconsole.ErrInventory || b != nil {
					t.Fatal("export escaped its grant")
				}
			}
			reject(fleetconsole.RenderInventory(data, format, resolve))
			reject(fleetconsole.RenderInventoryPage(data, q, resolve))
			for _, other := range []string{fleetconsole.InventoryPageCSV, fleetconsole.InventoryPagePrint, fleetconsole.InventoryCSV, fleetconsole.InventoryPrint, fleetconsole.InventoryPageScreen} {
				if other != format {
					reject(fleetconsole.ExportInventoryPage(data, q, other, resolve))
				}
			}
			changed := q
			changed.Page = 1
			reject(fleetconsole.ExportInventoryPage(data, changed, format, resolve))
			changed = q
			changed.OS = ""
			reject(fleetconsole.ExportInventoryPage(data, changed, format, resolve))
			for _, which := range []string{"revoked", "format", "step up", "expired", "query", "permission", "clock"} {
				for _, when := range []int{1, 2} {
					calls := 0
					reject(fleetconsole.ExportInventoryPage(data, q, format, func() (fleetconsole.InventoryAccess, time.Time, error) {
						calls++
						b, at := a, now
						if calls == when {
							switch which {
							case "revoked":
								b.Grant.Revoked = true
							case "format":
								b.Grant.Format = fleetconsole.InventoryPageScreen
							case "step up":
								b.Session.AuthenticatedAt = now.Add(-5 * time.Minute)
							case "expired":
								at = b.Grant.ValidUntil
							case "query":
								b.Grant.QuerySHA256[0] ^= 1
							case "permission":
								b.Grant.ExportCSV, b.Grant.ExportPrint = false, false
							case "clock":
								at = now.Add(-time.Second)
							}
						}
						return b, at, nil
					}))
					if calls != when {
						t.Fatal("wrong authorization boundary", which, calls)
					}
				}
			}
			q.AliasPrefix = "ASSET-999"
			q.Page = 1
			a.Grant.QuerySHA256, _ = data.QueryDigest(q)
			raw, err = fleetconsole.ExportInventoryPage(data, q, format, resolve)
			if err != nil || bytes.Contains(raw, []byte("ASSET-000")) {
				t.Fatal("empty page leaked assets", err)
			}
			if a.Grant.ExportCSV && !bytes.Contains(raw, []byte(",empty_page,1,1,0,0,0,12\r\n")) || a.Grant.ExportPrint && !bytes.Contains(raw, []byte("No assets match")) {
				t.Fatal("missing empty marker")
			}
		})
	}
}
