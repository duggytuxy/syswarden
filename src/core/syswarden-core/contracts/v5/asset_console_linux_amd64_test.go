package v5_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
)

func assetInputs(t *testing.T, format string) (v5.AssetInventory, fleetconsole.InventoryAccess, time.Time) {
	t.Helper()
	view, now, _, grant := v5.SyntheticFleetInputs(t, false)
	var tags []v5.AssetTag
	systems := []string{"AlmaLinux", "Debian", "Alpine", "Ubuntu", "Rocky Linux", "RHEL"}
	levels := []string{"high", "moderate", "unknown", "low", "critical"}
	for i, member := range view.Entries() {
		tags = append(tags, v5.AssetTag{Identity: member.NodeState.Identity, Alias: fmt.Sprintf("ASSET-%04d", i+1),
			OS: systems[i%len(systems)], Confidentiality: levels[i%len(levels)],
			Integrity: levels[(i+2)%len(levels)], Availability: levels[(i+4)%len(levels)]})
	}
	data, err := view.ClassifyAssets(grant.Selection, tags)
	if err != nil {
		t.Fatal(err)
	}
	s := syntheticAccess(now, grant).Session
	if format != fleetconsole.InventoryScreen {
		s.Method = "passkey"
		s.AuthenticatedAt = now.Add(-time.Minute)
		s.UserVerified, s.PhishingResistant = true, true
	}
	a := fleetconsole.InventoryAccess{Session: s, Grant: fleetconsole.InventoryGrant{
		Principal: s.Principal, SessionSHA256: s.SessionSHA256, InventorySHA256: data.Digest(), Role: s.Role,
		Policy: grant.Policy, Scope: grant.Scope, Selection: grant.Selection, Format: format,
		ValidFrom: now, ValidUntil: now.Add(time.Minute), MaxAge: time.Minute,
		Enabled: true, AllowPasswordTOTP: true, ReadAliases: true, ReadOS: true, ReadImpact: true, ReadExposure: true, ReadStatus: true,
		ExportCSV: format == fleetconsole.InventoryCSV, ExportPrint: format == fleetconsole.InventoryPrint,
	}}
	return data, a, now
}

func TestAssetConsoleFormatsAgree(t *testing.T) {
	for _, format := range []string{fleetconsole.InventoryScreen, fleetconsole.InventoryCSV, fleetconsole.InventoryPrint} {
		data, a, now := assetInputs(t, format)
		raw, err := json.Marshal(a)
		if err != nil || string(raw) != "{}" {
			t.Fatal("session material is serializable")
		}
		calls := 0
		b, err := fleetconsole.RenderInventory(data, format, func() (fleetconsole.InventoryAccess, time.Time, error) {
			calls++
			return a, now, nil
		})
		if err != nil || calls != 2 {
			t.Fatal(format, err, calls)
		}
		text := string(b)
		for _, secret := range []string{"node.simulated.", a.Grant.Scope.SHA256, a.Grant.Selection.Ref, a.Grant.Policy.Ref, "<script", "http:", "https:", "ZgotmplZ"} {
			if strings.Contains(text, secret) {
				t.Fatal("unapproved field", format)
			}
		}
		if format == fleetconsole.InventoryCSV {
			rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
			if err != nil || len(rows) != 13 || len(rows[0]) != 16 || strings.Count(text, "\r\n") != 13 {
				t.Fatal("CSV shape", err)
			}
			for i, r := range data.Rows() {
				row := rows[i+1]
				if row[0] != "syswarden.inventory-csv.v1" || row[1] != "Internal" || row[2] != data.AssessedAt().Format(time.RFC3339Nano) ||
					row[3] != now.Format(time.RFC3339Nano) || row[4] != r.Alias || row[5] != r.OS || row[6] != r.Confidentiality || row[7] != r.Integrity || row[8] != r.Availability ||
					row[9] != r.Group || row[10] != r.Classification || row[11] != r.Hosting || row[12] != r.HostingState || row[13] != r.Report || row[14] != r.Exposure || row[15] != "asset" {
					t.Fatal("CSV mismatch", i)
				}
				for _, cell := range row {
					if cell == "" || strings.ContainsAny(cell[:1], "=+-@\t\r\n ") {
						t.Fatal("unsafe cell")
					}
				}
			}
			continue
		}
		if strings.Contains(text, "assets printable") != (format == fleetconsole.InventoryPrint) {
			t.Fatal("wrong print output")
		}
		for _, r := range data.Rows() {
			_, rest, ok := strings.Cut(text, ">"+r.Alias+"</th>")
			row, _, closed := strings.Cut(rest, "</tr>")
			if !ok || !closed {
				t.Fatal("missing row")
			}
			for _, value := range []string{r.OS, r.Confidentiality, r.Integrity, r.Availability, r.Report, r.Group, strings.ReplaceAll(r.Hosting, "_", " ")} {
				if !strings.Contains(row, ">"+value+"<") {
					t.Fatal("row mismatch", value)
				}
			}
		}
	}
}

func TestAssetConsoleRefusesChangedAuthority(t *testing.T) {
	data, a, now := assetInputs(t, fleetconsole.InventoryCSV)
	type access = fleetconsole.InventoryAccess
	for name, mutate := range map[string]func(*access){
		"revoke":     func(v *access) { v.Session.Revoked = true },
		"disabled":   func(v *access) { v.Grant.Enabled = false },
		"principal":  func(v *access) { v.Session.Principal.SubjectSHA256[0]++ },
		"policy":     func(v *access) { v.Session.Policy.Ref = "other"; v.Grant.Policy = v.Session.Policy },
		"scope":      func(v *access) { v.Grant.Scope.Ref = "other" },
		"selection":  func(v *access) { v.Grant.Selection.Ref = "other" },
		"tags":       func(v *access) { v.Grant.InventorySHA256[0]++ },
		"credential": func(v *access) { v.Grant.RequireDeviceBound = true },
		"OS":         func(v *access) { v.Grant.ReadOS = false },
		"alias":      func(v *access) { v.Grant.ReadAliases = false },
		"impact":     func(v *access) { v.Grant.ReadImpact = false },
		"context":    func(v *access) { v.Grant.ReadExposure = false },
		"state":      func(v *access) { v.Grant.ReadStatus = false },
		"format":     func(v *access) { v.Grant.Format = fleetconsole.InventoryScreen },
		"print only": func(v *access) { v.Grant.ExportCSV = false; v.Grant.ExportPrint = true },
		"age":        func(v *access) { v.Grant.MaxAge = now.Sub(data.AssessedAt()) },
	} {
		for _, n := range []int{1, 2} {
			calls := 0
			raw, err := fleetconsole.RenderInventory(data, fleetconsole.InventoryCSV, func() (access, time.Time, error) {
				calls++
				b := a
				if calls == n {
					mutate(&b)
				}
				return b, now, nil
			})
			if err != fleetconsole.ErrInventory || raw != nil || calls != n {
				t.Fatal(name, n)
			}
		}
	}
	for _, end := range []time.Time{now.Add(-time.Nanosecond), a.Grant.ValidUntil, data.AssessedAt().Add(a.Grant.MaxAge)} {
		calls := 0
		raw, err := fleetconsole.RenderInventory(data, a.Grant.Format, func() (access, time.Time, error) {
			calls++
			if calls == 1 {
				return a, now, nil
			}
			return a, end, nil
		})
		if err != fleetconsole.ErrInventory || raw != nil {
			t.Fatal("expired inventory")
		}
	}
	a.Grant.Format = fleetconsole.InventoryPrint
	if raw, err := fleetconsole.RenderInventory(data, a.Grant.Format, func() (access, time.Time, error) { return a, now, nil }); err == nil || raw != nil {
		t.Fatal("CSV authorized printing")
	}
}

func TestAssetExportRequiresCurrentStrongAssurance(t *testing.T) {
	type access = fleetconsole.InventoryAccess
	for _, format := range []string{fleetconsole.InventoryCSV, fleetconsole.InventoryPrint} {
		data, a, now := assetInputs(t, format)
		for _, private := range []any{a.Grant, data, v5.AssetTag{Identity: v5.NodeIdentity{NodeID: "private"}, Alias: "ASSET-0001"}} {
			if raw, err := json.Marshal(private); err != nil || string(raw) != "{}" {
				t.Fatal("private fields exposed")
			}
		}
		for _, method := range []string{"password-totp", "passkey", "fido2-security-key"} {
			b := a
			b.Session.Method = method
			b.Session.UserVerified, b.Session.PhishingResistant = method != "password-totp", method != "password-totp"
			b.Session.DeviceBound = method == "fido2-security-key"
			b.Session.AuthenticatedAt = now.Add(-5*time.Minute + time.Nanosecond)
			for _, elapsed := range []time.Duration{0, time.Nanosecond} {
				calls := 0
				raw, err := fleetconsole.RenderInventory(data, format, func() (access, time.Time, error) {
					calls++
					if calls == 1 {
						return b, now, nil
					}
					return b, now.Add(elapsed), nil
				})
				if method == "password-totp" || elapsed != 0 {
					if raw != nil || err != fleetconsole.ErrInventory {
						t.Fatal("weak or expired export", format, method)
					}
				} else if err != nil || len(raw) == 0 || calls != 2 {
					t.Fatal("verified credential refused", method, err)
				}
			}
		}
	}
}
