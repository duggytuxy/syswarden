package v5_test

import (
	"crypto/sha256"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
)

func structureInputs(t *testing.T) (v5.FleetStateView, []alertview.TopologyInput, fleetconsole.StructureAccess) {
	t.Helper()
	view, _, _, selection := v5.SyntheticFleetInputs(t, false)
	now := view.AssessedAt()
	session := syntheticAccess(now, selection).Session
	g := fleetconsole.StructureGrant{Principal: session.Principal, SessionSHA256: session.SessionSHA256, Role: session.Role,
		Scope: selection.Scope, Policy: selection.Policy, Selection: selection.Selection,
		ReadAt: now, ExpiresAt: now.Add(20 * time.Second), Enabled: true, AllowPasswordTOTP: true,
		ReadCounts: true, IncludeForward: true, IncludeDeclared: true}
	a := fleetconsole.StructureAccess{Session: session, Grant: g}
	var inputs []alertview.TopologyInput
	for i, entry := range view.Entries() {
		id := entry.NodeState.Identity
		in := alertview.TopologyInput{Identity: id}
		pin := alertview.TopologyPin{Identity: id}
		if i != 0 {
			r := v5.NativeDeclared{Schema: v5.NativeDeclaredSchema, Scope: v5.NativeDeclaredScope, Generation: 1,
				CapturedUnixMS: now.UnixMilli(), Input: "matched", Ingress: "matched", Forward: "matched", Declared: "matched"}
			pin.EarliestUnixMS = now.UnixMilli() - 1000
			switch i {
			case 1:
				pin.EarliestUnixMS = now.UnixMilli() - 30000
			case 2:
				r.Input, r.Forward, r.Declared = "missing", "missing", "missing"
			case 3:
				r.Forward = "mismatch"
			case 4:
				r.Ingress = "missing"
			case 5:
				r.Declared = "unknown"
			case 6:
				r.Declared = "mismatch"
			case 7:
				pin.EarliestUnixMS = now.UnixMilli() - 25000
			}
			wire, err := v5.EncodeNativeDeclared(r)
			if err != nil {
				t.Fatal(err)
			}
			in.Wire = wire
			pin.Digest = sha256.Sum256(wire)
		}
		inputs = append(inputs, in)
		a.Pins = append(a.Pins, pin)
	}
	return view, inputs, a
}

func TestFleetStructureRechecksViewerAndEveryPin(t *testing.T) {
	view, inputs, a := structureInputs(t)
	now := a.Grant.ReadAt
	out, err := fleetconsole.RenderStructure(view, inputs, func() (fleetconsole.StructureAccess, time.Time, error) {
		return a, now, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		checks := 0
		got, err := fleetconsole.RenderStructure(view, inputs, func() (fleetconsole.StructureAccess, time.Time, error) {
			checks++
			if checks == 2 {
				time.Sleep(5 * time.Second)
			}
			return a, now, nil
		})
		if err != alertview.ErrUnavailable || got != nil || checks != 2 {
			t.Fatal("stalled clock extended the structural assessment")
		}
	})
	s := string(out)
	for _, label := range []string{"Firewall structure", ">Internal</p>", "Selected nodes</dt><dd>12", "Missing</dt><dd>2", "Mismatch</dt><dd>2",
		"Unknown</dt><dd>2", "Stale</dt><dd>1", "All matched</dt><dd>5", "Forwarding", "Declared rules", "Evidence gaps",
		"Structural differences", "cannot confirm a specific ban", now.Add(5 * time.Second).Format(time.RFC3339Nano)} {
		if !strings.Contains(s, label) {
			t.Fatalf("missing %q", label)
		}
	}
	for _, secret := range []string{"<script", "http:", "https:", "ZgotmplZ", inputs[0].Identity.NodeID, a.Grant.Selection.SHA256, a.Grant.Scope.SHA256, "generation", "captured_unix_ms"} {
		if strings.Contains(s, secret) {
			t.Fatal("private or external content")
		}
	}
	for _, test := range []string{"scope", "policy", "selection", "forward", "declared", "counts", "role", "substitution", "revoked", "changed pin", "stale", "rollback"} {
		t.Run(test, func(t *testing.T) {
			view, inputs, a := structureInputs(t)
			now := a.Grant.ReadAt
			switch test {
			case "scope":
				a.Grant.Scope.Ref += "other"
			case "policy":
				a.Grant.Policy.Ref += "other"
				a.Session.Policy = a.Grant.Policy
			case "selection":
				a.Grant.Selection.SHA256 = strings.Repeat("a", 64)
			case "forward":
				a.Grant.IncludeForward = false
			case "declared":
				a.Grant.IncludeDeclared = false
			case "counts":
				a.Grant.ReadCounts = false
			case "role":
				a.Grant.Role, a.Session.Role = "approver", "approver"
			case "substitution":
				inputs[2].Wire = inputs[3].Wire
			}
			calls := 0
			out, err := fleetconsole.RenderStructure(view, inputs, func() (fleetconsole.StructureAccess, time.Time, error) {
				calls++
				if calls == 2 {
					switch test {
					case "revoked":
						a.Session.Revoked = true
					case "changed pin":
						a.Pins[1].Digest[0] ^= 1
					case "stale":
						now = now.Add(5 * time.Second)
					case "rollback":
						now = now.Add(-time.Nanosecond)
					}
				}
				return a, now, nil
			})
			if err != alertview.ErrUnavailable || out != nil {
				t.Fatal("unapproved page")
			}
		})
	}
}
