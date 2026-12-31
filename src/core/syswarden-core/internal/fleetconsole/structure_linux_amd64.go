package fleetconsole

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"strings"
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
	// ReadEvidenceTiming adds private intervals only for affected
	// positions under a separate grant on this recorded selection.
	ReadEvidenceTiming bool
	// ReadFollowUps adds specific collector checks and affected layer
	// lists for every position. It confers no timing or change access.
	ReadFollowUps bool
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
		(g.ReadEvidenceTiming || g.ReadFollowUps) && (!g.ReadNodeChecks || g.PeerRevision == 0) ||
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
	Source         string
	Timing         *alertview.StructureTiming
	Steps          *alertview.LayerSteps
	CollectorCheck string
}

type structureTask struct {
	Label  string
	Count  int
	Groups []structureTaskGroup
}

type structureTaskGroup struct {
	taskScope
	Positions []int
}

// Layer labels come from a closed list and cannot contain commas. Keep
// missing and mismatched components separate even on the same layer.
type taskScope struct {
	Reason, Check              string
	Missing, Mismatch, Refresh string
}

// Keep each position in one task. Group only positions that require
// exactly the same checks, preserving order of first appearance.
func (d *structureDecision) groupStructureTask(label string, positions []int, steps map[int]alertview.LayerSteps) structureTask {
	task := structureTask{Label: label, Count: len(positions)}
	index := make(map[taskScope]int)
	for _, position := range positions {
		step := steps[position]
		key := taskScope{
			Reason: step.RefreshReason, Check: d.checks[position-1],
			Missing: strings.Join(step.Missing, ", "), Mismatch: strings.Join(step.Mismatch, ", "),
			Refresh: strings.Join(step.Refresh, ", "),
		}
		if source := d.sources[position-1]; source != "Supplied" {
			key.Reason = source
		}
		i, found := index[key]
		if !found {
			i = len(task.Groups)
			index[key] = i
			task.Groups = append(task.Groups, structureTaskGroup{taskScope: key})
		}
		task.Groups[i].Positions = append(task.Groups[i].Positions, position)
	}
	return task
}

type timedPosition struct {
	Position int
	*alertview.StructureTiming
	OldestObservation, OldestCapture bool
	LongestToCapture                 bool
}

// Exact comparisons come from the peer reader. Keep the formatted
// duration only for display and link every tied position in fleet order.
type structureWait struct {
	Label, Duration string
	Positions       []int
}

func (w *structureWait) add(position int, duration string) {
	w.Duration = duration
	w.Positions = append(w.Positions, position)
}

// Include only affected positions with permitted, current measurements.
// The shared deadline may also be limited by another part of the read.
type structureCutoff struct {
	Left             string
	Report, Firewall []int
	Viewer           bool
}

type structurePanel struct {
	alertview.StructureSummary
	Layers                        [4]structureLayer
	Recorded                      bool
	Differences, Gaps             int
	NodeChecks, EvidenceTiming    bool
	Affected                      []affectedNode
	Timed                         []timedPosition
	ToCollection, AfterCollection structureWait
	Tasks                         []structureTask
	Cutoff                        structureCutoff
	ByLayer                       [4]alertview.LayerReview
	Origins                       map[int]string
}

// LayerOrigin explains the selected sample without looking up a peer.
func (p *structurePanel) LayerOrigin(item alertview.LayerFinding) string {
	source := p.Origins[item.Position]
	if item.Finding == v5.Stale {
		return "Expired receipt"
	}
	if item.Finding == alertview.Unknown && source == "Supplied" {
		return "Inconclusive check"
	}
	return source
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
	at, until       time.Time
	sources, checks []string
	times           []peerread.StructureTimeline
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
		var sources, checks []string
		var times []peerread.StructureTimeline
		switch {
		case a.Grant.ReadFollowUps:
			var advice []peerread.StructureFollowUp
			at, until, advice, err = reader.StructureFollowUps(batch, fleet, a.Grant.PeerRevision, samples, deadline,
				a.Grant.ReadFollowUps, a.Grant.ReadEvidenceTiming)
			for _, row := range advice {
				sources = append(sources, row.Source)
				checks = append(checks, row.Check)
				if a.Grant.ReadEvidenceTiming {
					times = append(times, row.StructureTimeline)
				}
			}
		case a.Grant.ReadEvidenceTiming:
			at, until, times, err = reader.StructureTimelines(batch, fleet, a.Grant.PeerRevision, samples, deadline, a.Grant.ReadEvidenceTiming)
			for _, timeline := range times {
				sources = append(sources, timeline.Source)
			}
		case a.Grant.ReadNodeChecks:
			at, until, sources, err = reader.StructureSources(batch, fleet, a.Grant.PeerRevision, samples, deadline)
		default:
			at, until, err = reader.StructureWindow(batch, fleet, a.Grant.PeerRevision, samples, deadline)
		}
		if err != nil || ctx.Err() != nil || !slices.Equal(batch, rows) || !slices.Equal(pins, a.Pins) {
			return structureDecision{}, alertview.ErrUnavailable
		}
		// Registry resolution may reuse the caller's input descriptors.
		for i, sample := range samples {
			if inputs[i].Identity != sample.Identity || !bytes.Equal(inputs[i].Wire, sample.Wire) {
				return structureDecision{}, alertview.ErrUnavailable
			}
		}
		return structureDecision{StructureAccess: a, at: at, until: until, sources: sources, checks: checks, times: times}, nil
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
		if g.PeerRevision == 0 || len(a.sources) != len(inputs) || g.ReadEvidenceTiming && len(a.times) != len(inputs) ||
			g.ReadFollowUps && len(a.checks) != len(inputs) {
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
		panel.NodeChecks, panel.Gaps, panel.EvidenceTiming = true, inspection.Refresh, g.ReadEvidenceTiming
		panel.ByLayer = inspection.ByLayer
		if g.ReadFollowUps {
			panel.Tasks = []structureTask{
				a.groupStructureTask("Compare and refresh", inspection.Work.Both, inspection.ByPosition),
				a.groupStructureTask("Compare only", inspection.Work.CompareOnly, inspection.ByPosition),
				a.groupStructureTask("Refresh only", inspection.Work.RefreshOnly, inspection.ByPosition),
			}
		}
		panel.Origins = make(map[int]string, len(inspection.Affected))
		panel.ToCollection.Label = "Capture to collection"
		panel.AfterCollection.Label = "Collection to assessment"
		for _, row := range inspection.Affected {
			i := row.Position - 1
			node := affectedNode{StructureCheck: row, Source: a.sources[i]}
			panel.Origins[row.Position] = node.Source
			if g.ReadFollowUps {
				steps, found := inspection.ByPosition[row.Position]
				if !found {
					return nil, alertview.ErrUnavailable
				}
				node.Steps, node.CollectorCheck = &steps, a.checks[i]
			}
			if g.ReadEvidenceTiming && a.Pins[i].Digest != ([sha256.Size]byte{}) && row.Input != v5.Stale {
				t := a.times[i]
				timing, err := alertview.ProjectStructureTiming(t.Challenge, t.Capture, t.Observation, t.Collection, g.ReadAt, counts.RecheckAt)
				if err != nil {
					return nil, alertview.ErrUnavailable
				}
				node.Timing = &timing
				panel.Timed = append(panel.Timed, timedPosition{Position: row.Position, StructureTiming: &timing,
					OldestObservation: t.OldestObservation, OldestCapture: t.OldestCapture, LongestToCapture: t.LongestToCapture})
				if t.LongestToCollection {
					panel.ToCollection.add(row.Position, timing.CaptureToCollection)
				}
				if t.LongestAfterCollection {
					panel.AfterCollection.add(row.Position, timing.CollectionToAssessment)
				}
				cutoff := &panel.Cutoff
				cutoff.Left = timing.ReviewLeft
				cutoff.Viewer = a.Session.readUntil(g.ExpiresAt.UTC()).Equal(counts.RecheckAt)
				if t.ReportAtCutoff {
					cutoff.Report = append(cutoff.Report, row.Position)
				}
				if timing.FirewallAtCutoff {
					cutoff.Firewall = append(cutoff.Firewall, row.Position)
				}
			}
			panel.Affected = append(panel.Affected, node)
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
		last.Session != a.Session || last.Grant != g || !slices.Equal(last.Pins, a.Pins) || !slices.Equal(last.sources, a.sources) ||
		!slices.Equal(last.checks, a.checks) || !slices.Equal(last.times, a.times) {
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
