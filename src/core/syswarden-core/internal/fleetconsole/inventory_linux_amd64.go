package fleetconsole

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"strconv"
	"time"

	v5 "syswarden-core/contracts/v5"
)

const (
	InventoryPageScreen = "inventory-page"
	InventoryPageCSV    = "inventory-page-csv"
	InventoryPagePrint  = "inventory-page-print"
	InventoryScreen     = "inventory-screen"
	InventoryCSV        = "inventory-csv"
	InventoryPrint      = "inventory-print"
	maxInventoryBytes   = 8 << 20
)

var ErrInventory = errors.New("fleet inventory unavailable")

// InventoryGrant is a server-side decision for one format and a complete,
// independently authorized field set. Never derive it from request parameters.
// File production and delivery require separate checks outside this reader.
type InventoryGrant struct {
	Principal                                                 Principal         `json:"-"`
	SessionSHA256, InventorySHA256, QuerySHA256               [sha256.Size]byte `json:"-"`
	Role, Format                                              string            `json:"-"`
	Policy, Scope, Selection                                  v5.RateReference  `json:"-"`
	ValidFrom, ValidUntil                                     time.Time         `json:"-"`
	MaxAge                                                    time.Duration     `json:"-"`
	Enabled, Revoked, AllowPasswordTOTP, RequireDeviceBound   bool              `json:"-"`
	ReadAliases, ReadOS, ReadImpact, ReadExposure, ReadStatus bool              `json:"-"`
	ExportCSV, ExportPrint                                    bool              `json:"-"`
}

type InventoryAccess struct {
	Session SessionEvidence `json:"-"`
	Grant   InventoryGrant  `json:"-"`
}

func (a InventoryAccess) utc() InventoryAccess {
	a.Session = a.Session.utc()
	a.Grant.ValidFrom, a.Grant.ValidUntil = a.Grant.ValidFrom.UTC(), a.Grant.ValidUntil.UTC()
	return a
}

func (a InventoryAccess) authorize(data v5.AssetInventory, format string, now time.Time) (string, bool) {
	g := a.Grant
	age := now.Sub(data.AssessedAt())
	if !g.Enabled || g.Revoked || !g.ReadAliases || !g.ReadOS || !g.ReadImpact || !g.ReadExposure || !g.ReadStatus ||
		!data.Matches(g.Scope, g.Policy, g.Selection, g.InventorySHA256) || g.Policy != a.Session.Policy ||
		g.ValidFrom.IsZero() || now.Before(g.ValidFrom) || !now.Before(g.ValidUntil) || g.ValidUntil.Sub(g.ValidFrom) > time.Minute ||
		g.MaxAge <= 0 || g.MaxAge > v5.MaxSnapshotLifetime || age < 0 || age >= g.MaxAge || format != g.Format {
		return "", false
	}
	// Even a read-only principal must step up to a user-verified
	// phishing-resistant credential before a sensitive export.
	if format != InventoryScreen && format != InventoryPageScreen && (!a.Session.PhishingResistant || !a.Session.UserVerified ||
		now.Sub(a.Session.AuthenticatedAt) >= 5*time.Minute) {
		return "", false
	}
	if inventoryPageFormat(format) != (g.QuerySHA256 != [sha256.Size]byte{}) {
		return "", false
	}
	switch format {
	case InventoryScreen, InventoryPageScreen:
	case InventoryCSV, InventoryPageCSV:
		if !g.ExportCSV {
			return "", false
		}
	case InventoryPrint, InventoryPagePrint:
		if !g.ExportPrint {
			return "", false
		}
	default:
		return "", false
	}
	return a.Session.readRole(now, g.Principal, g.SessionSHA256, g.Role, g.AllowPasswordTOTP, g.RequireDeviceBound)
}

// RenderInventory returns a read-only document or a CSV for the same
// immutable selection. Resolve session and policy independently before and
// after formatting. Do not retain, publish or serve the bytes on revocation.
func RenderInventory(data v5.AssetInventory, format string, current func() (InventoryAccess, time.Time, error)) ([]byte, error) {
	if inventoryPageFormat(format) {
		return nil, ErrInventory
	}
	return renderAssets(data, format, v5.AssetQuery{}, current)
}

// RenderInventoryPage renders only the authorized range, without embedding
// other rows or turning a browsing decision into an export credential.
func RenderInventoryPage(data v5.AssetInventory, query v5.AssetQuery, current func() (InventoryAccess, time.Time, error)) ([]byte, error) {
	return renderAssets(data, InventoryPageScreen, query, current)
}

func inventoryPageFormat(format string) bool {
	return format == InventoryPageScreen || format == InventoryPageCSV || format == InventoryPagePrint
}

// ExportInventoryPage requires a separate, format-specific export grant
// for the exact query and snapshot. Never upgrade a screen or full export
// decision, even if this page happens to contain the entire selection.
func ExportInventoryPage(data v5.AssetInventory, query v5.AssetQuery, format string, current func() (InventoryAccess, time.Time, error)) ([]byte, error) {
	if format != InventoryPageCSV && format != InventoryPagePrint {
		return nil, ErrInventory
	}
	return renderAssets(data, format, query, current)
}

func renderAssets(data v5.AssetInventory, format string, query v5.AssetQuery, current func() (InventoryAccess, time.Time, error)) ([]byte, error) {
	if current == nil {
		return nil, ErrInventory
	}
	first, at, err := current()
	if err != nil {
		return nil, ErrInventory
	}
	first, at = first.utc(), at.UTC()
	role, ok := first.authorize(data, format, at)
	if !ok {
		return nil, ErrInventory
	}
	assets := &assetPanel{Print: format == InventoryPrint || format == InventoryPagePrint}
	if inventoryPageFormat(format) {
		page, err := data.Page(query, first.Grant.QuerySHA256)
		if err != nil {
			return nil, ErrInventory
		}
		assets.Rows = page.Rows
		assets.Page = &page
	} else {
		assets.Rows = data.Rows()
	}
	panel := panelData{Group: groupName(data.Group()), Role: role, MeasuredAt: data.AssessedAt().UTC().Format(time.RFC3339Nano),
		ReadAt: at.Format(time.RFC3339Nano), Inventory: assets}
	if panel.Group == "" {
		return nil, ErrInventory
	}
	var out bytes.Buffer
	if format == InventoryCSV || format == InventoryPageCSV {
		err = panel.writeInventory(&out)
	} else {
		err = ratesPage.Execute(&out, panel)
	}
	if err != nil || out.Len() > maxInventoryBytes {
		return nil, ErrInventory
	}
	last, end, err := current()
	end = end.UTC()
	if err != nil || end.Before(at) || last.utc() != first {
		return nil, ErrInventory
	}
	if _, ok := first.authorize(data, format, end); !ok {
		return nil, ErrInventory
	}
	return out.Bytes(), nil
}

type assetPanel struct {
	Rows  []v5.AssetRow
	Print bool
	Page  *v5.AssetPage
}

// Use only controlled labels and prefixed asset numbers. Never accept
// arbitrary cell text, user formulas or node-supplied names.
func (p panelData) writeInventory(out *bytes.Buffer) error {
	w := csv.NewWriter(out)
	w.UseCRLF = true
	schema := "syswarden.inventory-csv.v1"
	header := []string{"Schema", "Selected group", "Assessed UTC", "Reviewed UTC", "Asset", "Operating system",
		"Confidentiality", "Integrity", "Availability", "Exposure group", "Classification state", "Hosting", "Hosting state", "Node report", "Last assessed exposure", "Record type"}
	// Include the scope on each record so a single page cannot be mistaken
	// for the original inventory. Preserve the existing full CSV format.
	columns := len(header)
	var bounds []string
	if page := p.Inventory.Page; page != nil {
		schema = "syswarden.inventory-page-csv.v1"
		header = append(header, "Page", "Pages", "First row", "Last row", "Matched assets", "Authorized assets")
		bounds = []string{strconv.Itoa(page.Query.Page), strconv.Itoa(page.Pages), strconv.Itoa(page.First), strconv.Itoa(page.Last), strconv.Itoa(page.Matched), strconv.Itoa(page.Total)}
	}
	if err := w.Write(header); err != nil {
		return err
	}
	if len(p.Inventory.Rows) == 0 {
		row := make([]string, columns)
		row[0], row[1], row[2], row[3] = schema, p.Group, p.MeasuredAt, p.ReadAt
		row[len(row)-1] = "empty_selection"
		if p.Inventory.Page != nil {
			row[len(row)-1] = "empty_page"
		}
		if err := w.Write(append(row, bounds...)); err != nil {
			return err
		}
	}
	for _, r := range p.Inventory.Rows {
		row := []string{schema, p.Group, p.MeasuredAt, p.ReadAt, r.Alias, r.OS, r.Confidentiality,
			r.Integrity, r.Availability, r.Group, r.Classification, r.Hosting, r.HostingState, r.Report, r.Exposure, "asset"}
		if err := w.Write(append(row, bounds...)); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}
