package fleetconsole

import (
	"bytes"
	"encoding/csv"
	"testing"
)

func TestEmptyInventoryKeepsExportScope(t *testing.T) {
	panel := panelData{Group: "Internal", MeasuredAt: "2026-01-01T00:00:00Z", ReadAt: "2026-01-01T00:00:01Z", Inventory: &assetPanel{}}
	var out bytes.Buffer
	if err := panel.writeInventory(&out); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(records) != 2 || len(records[1]) != 16 {
		t.Fatal("missing empty marker", err)
	}
	row := records[1]
	if row[0] != "syswarden.inventory-csv.v1" || row[1] != panel.Group || row[2] != panel.MeasuredAt || row[3] != panel.ReadAt || row[15] != "empty_selection" {
		t.Fatal("missing context")
	}
	for _, value := range row[4:15] {
		if value != "" {
			t.Fatal("invented asset")
		}
	}
}
