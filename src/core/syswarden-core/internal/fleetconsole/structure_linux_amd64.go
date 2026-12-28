package fleetconsole

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
)

// StructureGrant authorizes counts for one whole selection at a single
// assessment instant. A coverage or inventory grant cannot supply it.
type StructureGrant struct {
	Principal                                               Principal
	SessionSHA256                                           [sha256.Size]byte
	Role                                                    string
	Scope, Policy, Selection                                v5.RateReference
	ReadAt, ExpiresAt                                       time.Time
	Enabled, Revoked, AllowPasswordTOTP, RequireDeviceBound bool
	ReadCounts, IncludeForward, IncludeDeclared             bool
}

// StructureAccess comes from the authenticated server, never the browser.
// Resolve the exact ordered pins independently of the submitted receipts.
type StructureAccess struct {
	Session SessionEvidence         `json:"-"`
	Grant   StructureGrant          `json:"-"`
	Pins    []alertview.TopologyPin `json:"-"`
}

func (a StructureAccess) authorize(fleet v5.FleetStateView, now time.Time) (string, bool) {
	g := a.Grant
	if !g.Enabled || g.Revoked || !g.ReadCounts || !g.IncludeForward || !g.IncludeDeclared ||
		len(a.Pins) > v5.MaxNodeStateInventoryMembers || !fleet.InScope(g.Scope) || !fleet.UnderPolicy(g.Policy) ||
		a.Session.Policy != g.Policy || !g.ReadAt.Equal(fleet.AssessedAt()) || now.Before(g.ReadAt) ||
		!now.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.ReadAt) > v5.NativeTopologyLifetime {
		return "", false
	}
	return a.Session.readRole(now, g.Principal, g.SessionSHA256, g.Role, g.AllowPasswordTOTP, g.RequireDeviceBound)
}

type structureLayer struct {
	Label string
	alertview.StructureCounts
}

type structurePanel struct {
	alertview.StructureSummary
	Layers [4]structureLayer
}

// RenderStructure builds an offline point-in-time summary. Check the same
// viewer and receipt selection after rendering. The caller must enforce
// authorization again on deferred delivery and discard expired output.
func RenderStructure(fleet v5.FleetStateView, inputs []alertview.TopologyInput, current func() (StructureAccess, time.Time, error)) ([]byte, error) {
	if current == nil {
		return nil, alertview.ErrUnavailable
	}
	started := time.Now()
	a, at, err := current()
	at = at.UTC()
	role, ok := a.authorize(fleet, at)
	if err != nil || !ok || !at.Equal(a.Grant.ReadAt) {
		return nil, alertview.ErrUnavailable
	}
	a.Pins = slices.Clone(a.Pins)
	g := a.Grant
	read := alertview.TopologyRead{Access: alertview.Authorized, Selection: g.Selection, Now: at, ValidUntil: g.ExpiresAt,
		Pins: a.Pins, IncludeForward: g.IncludeForward, IncludeDeclared: g.IncludeDeclared}
	counts, err := alertview.SummarizeStructure(read, fleet, inputs)
	if err != nil {
		return nil, alertview.ErrUnavailable
	}
	panel := structurePanel{StructureSummary: counts, Layers: [4]structureLayer{
		{"Input", counts.Input}, {"Ingress", counts.Ingress}, {"Forwarding", counts.Forward}, {"Declared rules", counts.Declared},
	}}
	data := panelData{Role: role, Group: groupName(fleet.Group()), ReadAt: at.Format(time.RFC3339Nano), Structure: &panel}
	var out bytes.Buffer
	if data.Group == "" || ratesPage.Execute(&out, data) != nil {
		return nil, alertview.ErrUnavailable
	}
	last, end, err := current()
	end = end.UTC()
	if err != nil || end.Before(at) || !end.Before(counts.RecheckAt) || last.Session != a.Session || last.Grant != g || !slices.Equal(last.Pins, a.Pins) {
		return nil, alertview.ErrUnavailable
	}
	// Do not return time spent rendering if the authority clock stalls.
	elapsedEnd := at.Add(time.Since(started))
	if elapsedEnd.After(end) {
		end = elapsedEnd
	}
	if _, ok := last.authorize(fleet, end); !ok || !end.Before(counts.RecheckAt) {
		return nil, alertview.ErrUnavailable
	}
	return out.Bytes(), nil
}
