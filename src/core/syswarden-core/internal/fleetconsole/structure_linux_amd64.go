package fleetconsole

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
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
	// A nonzero revision requires a matching recorded refresh. Never
	// downgrade this grant to an ordinary offline structure read.
	PeerRevision uint64
	// ReadNodeChecks additionally authorizes selection positions, report
	// availability and the intersection of layer findings for this batch.
	ReadNodeChecks bool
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

type affectedNode struct {
	alertview.StructureCheck
	Source string
}

type structurePanel struct {
	alertview.StructureSummary
	Layers            [4]structureLayer
	Recorded          bool
	Differences, Gaps int
	NodeChecks        bool
	Affected          []affectedNode
}

// RenderStructure builds an offline point-in-time summary. Check the same
// viewer and receipt selection after rendering. The caller must enforce
// authorization again on deferred delivery and discard expired output.
func RenderStructure(fleet v5.FleetStateView, inputs []alertview.TopologyInput, current func() (StructureAccess, time.Time, error)) ([]byte, error) {
	if current == nil {
		return nil, alertview.ErrUnavailable
	}
	return renderStructure(fleet, inputs, func() (structureDecision, error) {
		a, at, err := current()
		if a.Grant.PeerRevision != 0 || a.Grant.ReadNodeChecks {
			return structureDecision{}, alertview.ErrUnavailable
		}
		return structureDecision{StructureAccess: a, at: at.UTC(), until: a.Grant.ExpiresAt.UTC()}, err
	})
}

type structureDecision struct {
	StructureAccess
	at, until time.Time
	sources   []string
}

// RenderPeerStructure binds an offline counts grant to the complete latest
// recorded refresh. The trusted resolver supplies both the viewer decision
// and its peer revision. Keep inputs immutable and reauthorize at delivery.
func RenderPeerStructure(ctx context.Context, reader *peerread.Reader, rows []peerread.Row, fleet v5.FleetStateView,
	inputs []alertview.TopologyInput, current func() (StructureAccess, error)) ([]byte, error) {
	if ctx == nil || current == nil || reader == nil || len(rows) == 0 || len(rows) > peerread.MaxPeers || len(rows) != len(inputs) {
		return nil, alertview.ErrUnavailable
	}
	batch := slices.Clone(rows)
	resolve := func() (structureDecision, error) {
		if ctx.Err() != nil {
			return structureDecision{}, alertview.ErrUnavailable
		}
		a, err := current()
		if err != nil || a.Grant.PeerRevision == 0 || len(a.Pins) != len(inputs) || ctx.Err() != nil {
			return structureDecision{}, alertview.ErrUnavailable
		}
		if _, ok := a.authorize(fleet, fleet.AssessedAt()); !ok {
			return structureDecision{}, alertview.ErrUnavailable
		}
		pins := slices.Clone(a.Pins)
		samples := make([]peerread.StructureSample, len(inputs))
		for i, pin := range pins {
			if inputs[i].Identity != pin.Identity {
				return structureDecision{}, alertview.ErrUnavailable
			}
			samples[i] = peerread.StructureSample{Identity: pin.Identity, Digest: pin.Digest,
				EarliestUnixMS: pin.EarliestUnixMS, Wire: inputs[i].Wire}
		}
		deadline := a.Session.readUntil(a.Grant.ExpiresAt.UTC())
		var at, until time.Time
		var sources []string
		if a.Grant.ReadNodeChecks {
			at, until, sources, err = reader.StructureSources(batch, fleet, a.Grant.PeerRevision, samples, deadline)
		} else {
			at, until, err = reader.StructureWindow(batch, fleet, a.Grant.PeerRevision, samples, deadline)
		}
		if err != nil || ctx.Err() != nil || !slices.Equal(batch, rows) || !slices.Equal(pins, a.Pins) {
			return structureDecision{}, alertview.ErrUnavailable
		}
		return structureDecision{StructureAccess: a, at: at, until: until, sources: sources}, nil
	}
	page, err := renderStructure(fleet, inputs, resolve)
	if err != nil || ctx.Err() != nil {
		return nil, alertview.ErrUnavailable
	}
	return page, nil
}

func renderStructure(fleet v5.FleetStateView, inputs []alertview.TopologyInput, current func() (structureDecision, error)) ([]byte, error) {
	started := time.Now()
	a, err := current()
	at := a.at
	role, ok := a.authorize(fleet, at)
	if err != nil || !ok || (a.Grant.PeerRevision == 0 && !at.Equal(a.Grant.ReadAt)) {
		return nil, alertview.ErrUnavailable
	}
	a.Pins = slices.Clone(a.Pins)
	g := a.Grant
	read := alertview.TopologyRead{Access: alertview.Authorized, Selection: g.Selection, Now: g.ReadAt, ValidUntil: g.ExpiresAt,
		Pins: a.Pins, IncludeForward: g.IncludeForward, IncludeDeclared: g.IncludeDeclared}
	var inspection alertview.StructureInspection
	if g.ReadNodeChecks {
		if g.PeerRevision == 0 || len(a.sources) != len(inputs) {
			return nil, alertview.ErrUnavailable
		}
		inspection, err = alertview.InspectStructure(read, fleet, inputs, g.ReadNodeChecks)
	} else {
		inspection.StructureSummary, err = alertview.SummarizeStructure(read, fleet, inputs)
	}
	counts := inspection.StructureSummary
	if err != nil {
		return nil, alertview.ErrUnavailable
	}
	counts.RecheckAt = a.Session.readUntil(counts.RecheckAt)
	if a.until.Before(counts.RecheckAt) {
		counts.RecheckAt = a.until
	}
	if !at.Before(counts.RecheckAt) {
		return nil, alertview.ErrUnavailable
	}
	panel := structurePanel{StructureSummary: counts, Recorded: g.PeerRevision != 0,
		Differences: counts.Nodes.Missing + counts.Nodes.Mismatch, Gaps: counts.Nodes.Unknown + counts.Nodes.Stale,
		Layers: [4]structureLayer{
			{"Input", counts.Input}, {"Ingress", counts.Ingress}, {"Forwarding", counts.Forward}, {"Declared rules", counts.Declared},
		}}
	if g.ReadNodeChecks {
		panel.NodeChecks, panel.Gaps = true, inspection.Refresh
		for _, row := range inspection.Affected {
			panel.Affected = append(panel.Affected, affectedNode{row, a.sources[row.Position-1]})
		}
	}
	data := panelData{Role: role, Group: groupName(fleet.Group()), ReadAt: g.ReadAt.UTC().Format(time.RFC3339Nano), Structure: &panel}
	var out bytes.Buffer
	if data.Group == "" || ratesPage.Execute(&out, data) != nil {
		return nil, alertview.ErrUnavailable
	}
	last, err := current()
	end := last.at
	if err != nil || end.Before(at) || !end.Before(counts.RecheckAt) || !last.until.Equal(a.until) ||
		last.Session != a.Session || last.Grant != g || !slices.Equal(last.Pins, a.Pins) || !slices.Equal(last.sources, a.sources) {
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
