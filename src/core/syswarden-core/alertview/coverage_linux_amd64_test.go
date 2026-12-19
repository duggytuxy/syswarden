package alertview

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/observation"
	"syswarden-core/peerread"
)

func coverageFixture(t *testing.T) (*triageCase, CoverageGrant) {
	t.Helper()
	c := triageFixture(t)
	first, ok := c.rows[0].Entry()
	second, other := c.rows[1].Entry()
	if !ok || !other {
		t.Fatal("missing peer")
	}
	a := observation.Assessment{
		Disposition: observation.Deferred, ReducedCoverage: true,
		Capabilities: observation.CapabilitiesMatched, Metadata: observation.BTFMatched,
		Native: observation.NativeSources{
			Logs: observation.NativeObserved, Audit: observation.NativeDegraded, Notifications: observation.NativeUnavailable,
			Reconciliation: observation.NativeObserved, Filtering: observation.NativeUnknown,
		},
	}
	return c, CoverageGrant{TriageGrant: c.grant, AllowCoverage: true, Reports: []CoverageReport{
		{Identity: first.Identity, Snapshot: first.Selection, CapturedAt: instant.Add(-time.Second), ValidUntil: instant.Add(time.Minute), Assessment: a},
		{Identity: second.Identity, Missing: true},
	}}
}

func (c *triageCase) readCoverage(t *testing.T, g CoverageGrant) ([]byte, v5.CoverageTriage) {
	t.Helper()
	calls := 0
	data, err := ReadCoverageTriage(c.reader, c.rows, func() (CoverageGrant, error) { calls++; return g, nil }, c.fleet, c.inputs)
	if err != nil || calls != 2 {
		t.Fatal("authorized coverage unavailable", err)
	}
	p, err := v5.DecodeCoverageTriage(data)
	if err != nil {
		t.Fatal(err)
	}
	return data, p
}

func TestTriageCoverageSignedCollector(t *testing.T) {
	c, g := coverageFixture(t)
	raw, page := c.readCoverage(t, g)
	golden, err := os.ReadFile("testdata/triage-coverage.json")
	if err != nil || !bytes.Equal(raw, golden) {
		t.Fatal("consumer fixture differs from signed collector projection", err)
	}
	if page.Coverage.Missing != 1 || page.Coverage.Deferred != 1 || page.Coverage.NotRequested != 0 || page.Coverage.Filtering.Unknown != 1 {
		t.Fatal("diagnostic match upgraded source availability")
	}
	for _, value := range []any{g, g.Reports[0]} {
		if b, err := json.Marshal(value); err != nil || string(b) != "{}" {
			t.Fatal("serialized private assessment")
		}
	}
	_, original := c.read(t)
	page.Schema = v5.TriageSchema
	v1, err := v5.EncodeTriage(page.Triage)
	want, check := v5.EncodeTriage(original)
	if err != nil || check != nil || !bytes.Equal(v1, want) {
		t.Fatal("source disclosure changed the underlying event page")
	}
	// A different prerequisite result cannot reveal kernel metadata or
	// capabilities. Actual native gaps must remain visible.
	g.Reports[0].Assessment.Metadata = observation.BTFInvalid
	g.Reports[0].Assessment.Capabilities = observation.CapabilitiesExcess
	slices.Reverse(c.inputs)
	again, _ := c.readCoverage(t, g)
	if !bytes.Equal(raw, again) {
		t.Fatal("private prerequisites or delivery order changed the page")
	}
}

func TestTriageCoverageMixedPeers(t *testing.T) {
	c, g := coverageFixture(t)
	ids := []v5.NodeIdentity{g.Reports[0].Identity, node, node, node}
	ids[2].NodeID = "node.fixture.3"
	ids[3].NodeID = "node.fixture.4"
	c.enrollReports(t, ids, true, true, false)
	g.Page, c.fleet = selection(t, fleetFixture(t, ids...), "all", c.inputs...)
	g.Reports = nil
	for _, row := range c.rows {
		e, _ := row.Entry()
		if e.ReportState != v5.Present {
			g.Reports = append(g.Reports, CoverageReport{Identity: e.Identity, Missing: true})
			continue
		}
		g.Reports = append(g.Reports, CoverageReport{Identity: e.Identity, Snapshot: e.Selection, CapturedAt: instant,
			ValidUntil: instant.Add(25 * time.Second), Assessment: observation.Assess(observation.Request{}, observation.NativeSources{Logs: observation.NativeObserved})})
	}
	g.Reports[0].Assessment.Native.Audit = observation.NativeDegraded
	g.Reports[2].Assessment.Native.Logs = observation.NativeUnavailable
	_, out := c.readCoverage(t, g)
	counts := out.Coverage
	if out.Peers != 4 || out.Gaps != 1 || counts.Missing != 2 || counts.NotRequested != 2 || out.Until != instant.Unix()+25 ||
		counts.Logs != (v5.SourceCounts{Observed: 2}) || counts.Audit != (v5.SourceCounts{Degraded: 1, Unknown: 1}) ||
		counts.Filtering.Unknown != 2 {
		t.Fatal("unreachable or missing report upgraded observation coverage")
	}
	// A second delivery of the same signed report can only produce a cached
	// row. It cannot confer current native coverage on a new refresh.
	var err error
	c.rows, err = c.reader.Refresh(t.Context())
	if err != nil || !c.rows[0].Cached() {
		t.Fatal("expected historical retry", err)
	}
	_, out = c.readCoverage(t, g)
	if out.Gaps != 4 || out.Coverage != (v5.TriageCoverage{Missing: 4}) {
		t.Fatal("cached reports counted as evidence")
	}
}

func TestTriageCoverageExpiry(t *testing.T) {
	c, g := coverageFixture(t)
	g.Reports[0].ValidUntil = instant.Add(10*time.Second + time.Millisecond)
	_, p := c.readCoverage(t, g)
	if p.Until != instant.Unix()+10 {
		t.Fatal("deadline rounded up")
	}
	c.now = g.Reports[0].ValidUntil
	_, p = c.readCoverage(t, g)
	if p.Gaps != 1 || p.Coverage != (v5.TriageCoverage{Missing: 2}) {
		t.Fatal("expired assessment filled a report gap")
	}
	c.now = instant.Add(40 * time.Second)
	g.Reports[0].ValidUntil = instant.Add(time.Minute)
	_, p = c.readCoverage(t, g)
	if p.Gaps != 2 || p.Coverage != (v5.TriageCoverage{Missing: 2}) {
		t.Fatal("assessment refreshed an expired collector")
	}
	c, g = coverageFixture(t)
	c.inputs = nil
	g.Page.Pins = nil
	g.Reports[0] = CoverageReport{Identity: g.Reports[0].Identity, Missing: true}
	_, p = c.readCoverage(t, g)
	if len(p.Events) != 0 || p.Gaps != 1 || p.Coverage != (v5.TriageCoverage{Missing: 2}) {
		t.Fatal("empty page dropped coverage gaps")
	}
}

func TestTriageCoverageObservationWindow(t *testing.T) {
	c, g := coverageFixture(t)
	expiry := instant.Add(10*time.Second + time.Nanosecond)
	c.beforeSign = func(s *v5.NodeSnapshot) {
		s.ObservedAt.Value = expiry.Add(-peerread.MaxAge).Format(time.RFC3339Nano)
	}
	c.enroll(t, g.Reports[0].Identity, g.Reports[1].Identity)
	entry, _ := c.rows[0].Entry()
	g.Reports[0].Snapshot = entry.Selection
	_, p := c.readCoverage(t, g)
	if p.Until != expiry.Unix() || p.Coverage.Deferred != 1 || p.Gaps != 1 {
		t.Fatal("later collection or assessment renewed the agent observation")
	}
	c.now = expiry.Add(-time.Nanosecond)
	if raw, err := ReadCoverageTriage(c.reader, c.rows, func() (CoverageGrant, error) { return g, nil }, c.fleet, c.inputs); err == nil || raw != nil {
		t.Fatal("rounded up the final fraction of the observation window")
	}
	// The observation expires during reauthorization. The collector report
	// itself remains current and the historical events remain available.
	calls := 0
	raw, err := ReadCoverageTriage(c.reader, c.rows, func() (CoverageGrant, error) {
		calls++
		if calls == 2 {
			c.now = expiry
		}
		return g, nil
	}, c.fleet, c.inputs)
	if err != nil || calls != 2 {
		t.Fatal("observation expiry suppressed the historical page", err)
	}
	p, err = v5.DecodeCoverageTriage(raw)
	if err != nil || p.Coverage != (v5.TriageCoverage{Missing: 2}) || p.Gaps != 1 ||
		p.Until != c.rows[0].CurrentUntil().Unix() || len(p.Events) != 4 {
		t.Fatal("expired observation counted at delivery or changed transport coverage", err)
	}
}

func TestTriageCoverageLaggingPeer(t *testing.T) {
	for name, change := range map[string]func(*v5.NodeSnapshot){
		"stale":          func(s *v5.NodeSnapshot) { s.ObservedAt.State = v5.Stale },
		"partial":        func(s *v5.NodeSnapshot) { s.ObservedAt.State = v5.Partial },
		"missing":        func(s *v5.NodeSnapshot) { s.ObservedAt = v5.Field{State: v5.Missing} },
		"expired":        func(s *v5.NodeSnapshot) { s.ObservedAt.Value = instant.Add(-peerread.MaxAge).Format(time.RFC3339Nano) },
		"future":         func(s *v5.NodeSnapshot) { s.ObservedAt.Value = instant.Add(time.Nanosecond).Format(time.RFC3339Nano) },
		"unknown clock":  func(s *v5.NodeSnapshot) { s.ClockQuality.Value = "unknown" },
		"unsynchronized": func(s *v5.NodeSnapshot) { s.ClockQuality.Value = "unsynchronized" },
		"stale clock":    func(s *v5.NodeSnapshot) { s.ClockQuality.State = v5.Stale },
	} {
		t.Run(name, func(t *testing.T) {
			c, g := coverageFixture(t)
			ids := []v5.NodeIdentity{g.Reports[0].Identity, g.Reports[1].Identity}
			c.beforeSign = func(s *v5.NodeSnapshot) {
				if s.Identity == ids[0] {
					change(s)
				}
			}
			c.enrollReports(t, ids, true, true)
			first, _ := c.rows[0].Entry()
			second, _ := c.rows[1].Entry()
			g.Reports[0].Snapshot = first.Selection
			g.Reports[0].ValidUntil = instant.Add(time.Millisecond)
			g.Reports[1] = CoverageReport{Identity: ids[1], Snapshot: second.Selection, CapturedAt: instant,
				ValidUntil: instant.Add(time.Minute), Assessment: observation.Assess(observation.Request{},
					observation.NativeSources{Logs: observation.NativeUnavailable})}
			raw, p := c.readCoverage(t, g)
			if p.Peers != 2 || p.Gaps != 0 || p.Coverage.Missing != 1 || p.Coverage.NotRequested != 1 ||
				p.Coverage.Logs.Unavailable != 1 || p.Until != c.rows[1].CurrentUntil().Unix() {
				t.Fatal("lagging peer changed the healthy peer's coverage or lifetime")
			}
			g.Reports[0] = CoverageReport{Identity: ids[0], Missing: true}
			missing, _ := c.readCoverage(t, g)
			if !bytes.Equal(raw, missing) {
				t.Fatal("unusable assessment disclosed additional information")
			}
		})
	}
}

func TestTriageCoverageFinalLookup(t *testing.T) {
	for name, mutate := range map[string]func(*triageCase, *CoverageGrant){
		"epoch":      func(_ *triageCase, g *CoverageGrant) { g.Reports[0].Identity.Epoch = "later" },
		"expiry":     func(_ *triageCase, g *CoverageGrant) { g.Reports[0].ValidUntil = instant.Add(time.Second) },
		"metadata":   func(_ *triageCase, g *CoverageGrant) { g.Reports[0].Assessment.Metadata = observation.BTFInvalid },
		"pins":       func(_ *triageCase, g *CoverageGrant) { g.Page.Pins[0].SHA256 = g.Scope.SHA256 },
		"population": func(c *triageCase, _ *CoverageGrant) { slices.Reverse(c.rows) },
		"retry":      func(c *triageCase, _ *CoverageGrant) { c.inputs[len(c.inputs)-1].Event.Severity.Value = "low" },
	} {
		t.Run(name, func(t *testing.T) {
			c, g := coverageFixture(t)
			lookups := 0
			c.beforePeerLookup = func() {
				lookups++
				if lookups == 2 {
					mutate(c, &g)
				}
			}
			raw, err := ReadCoverageTriage(c.reader, c.rows, func() (CoverageGrant, error) { return g, nil }, c.fleet, c.inputs)
			if lookups != 2 || err != ErrUnavailable || raw != nil {
				t.Fatal("shared storage changed after the final grant check", err)
			}
		})
	}
}

func TestTriageCoverageRejectsMisboundEvidence(t *testing.T) {
	for label, alter := range map[string]func(*CoverageGrant){
		"ungranted":                   func(g *CoverageGrant) { g.AllowCoverage = false },
		"correlation denied":          func(g *CoverageGrant) { g.AllowGrouping = false },
		"truncated":                   func(g *CoverageGrant) { g.Reports = g.Reports[:1] },
		"extra":                       func(g *CoverageGrant) { g.Reports = append(g.Reports, g.Reports[1]) },
		"reordered":                   func(g *CoverageGrant) { slices.Reverse(g.Reports) },
		"duplicate":                   func(g *CoverageGrant) { g.Reports[1] = g.Reports[0] },
		"epoch":                       func(g *CoverageGrant) { g.Reports[0].Identity.Epoch = "later" },
		"different document":          func(g *CoverageGrant) { g.Reports[0].Snapshot.SHA256 = g.Scope.SHA256 },
		"different collector":         func(g *CoverageGrant) { g.Reports[0].Snapshot.CollectorID = "another" },
		"different snapshot":          func(g *CoverageGrant) { g.Reports[0].Snapshot.SnapshotID = "another" },
		"assessment after collection": func(g *CoverageGrant) { g.Reports[0].CapturedAt = instant.Add(time.Nanosecond) },
		"before capture":              func(g *CoverageGrant) { g.Reports[0].ValidUntil = instant },
		"unbounded":                   func(g *CoverageGrant) { g.Reports[0].ValidUntil = instant.Add(peerread.MaxAge) },
		"no whole second":             func(g *CoverageGrant) { g.Reports[0].ValidUntil = instant.Add(time.Millisecond) },
		"hidden payload":              func(g *CoverageGrant) { g.Reports[1].Assessment = g.Reports[0].Assessment },
		"missing without declaration": func(g *CoverageGrant) { g.Reports[1].Missing = false },
		"fabricated coverage":         func(g *CoverageGrant) { g.Reports[0].Assessment.ReducedCoverage = false },
		"invalid state":               func(g *CoverageGrant) { g.Reports[0].Assessment.Native.Audit = 255 },
	} {
		t.Run(label, func(t *testing.T) {
			c, g := coverageFixture(t)
			alter(&g)
			if raw, err := ReadCoverageTriage(c.reader, c.rows, func() (CoverageGrant, error) { return g, nil }, c.fleet, c.inputs); err == nil || raw != nil {
				t.Fatal("disclosed unauthorized coverage")
			}
		})
	}
}

func TestTriageCoverageRevocationDuringRead(t *testing.T) {
	c, _ := coverageFixture(t)
	if raw, err := ReadCoverageTriage(c.reader, c.rows, nil, c.fleet, c.inputs); err == nil || raw != nil {
		t.Fatal("missing resolver")
	}
	for _, change := range []string{"revoked", "superseded", "changed report", "changed evidence time", "peer revision", "scope", "clock", "resolver failure"} {
		t.Run(change, func(t *testing.T) {
			c, g := coverageFixture(t)
			calls := 0
			current := func() (CoverageGrant, error) {
				calls++
				if calls == 2 {
					switch change {
					case "revoked":
						g.AllowCoverage = false
					case "superseded":
						g.Revision++
					case "changed report":
						g.Reports[0].Assessment.Native.Logs = observation.NativeUnavailable
					case "changed evidence time":
						g.Reports[0].CapturedAt = instant
					case "peer revision":
						c.auth.Trust.Revision++
					case "scope":
						g.Scope.Ref = "different"
					case "clock":
						c.now = c.now.Add(-time.Nanosecond)
					case "resolver failure":
						return g, ErrUnavailable
					}
				}
				return g, nil
			}
			if raw, err := ReadCoverageTriage(c.reader, c.rows, current, c.fleet, c.inputs); calls != 2 || err == nil || raw != nil {
				t.Fatal("grant change disclosed a partial result")
			}
		})
	}
}

func TestTriageCoverageCollectorCutoff(t *testing.T) {
	c, g := coverageFixture(t)
	c.now = instant.Add(time.Nanosecond)
	c.enroll(t, g.Reports[0].Identity, g.Reports[1].Identity)
	g.Reports[0] = CoverageReport{Identity: g.Reports[0].Identity, Missing: true}
	if raw, err := ReadCoverageTriage(c.reader, c.rows, func() (CoverageGrant, error) { return g, nil }, c.fleet, c.inputs); err == nil || raw != nil {
		t.Fatal("missing assessment bypassed the historical cutoff")
	}
}

func TestTriageCoverageFleetPopulation(t *testing.T) {
	const population = 500
	c := &triageCase{now: instant}
	ids := make([]v5.NodeIdentity, population)
	for i := range ids {
		ids[i] = node
		ids[i].NodeID = fmt.Sprintf("peer.%03d", i)
	}
	c.enrollReports(t, ids, true, true, true, true, false)
	page, fleet := selection(t, fleetFixture(t, ids...), "all")
	c.fleet = fleet
	g := CoverageGrant{TriageGrant: TriageGrant{Scope: c.auth.Trust.Scope, PeerRevision: 2, Revision: 7, AllowGrouping: true, Page: page}, AllowCoverage: true}
	for i, row := range c.rows {
		e, _ := row.Entry()
		report := CoverageReport{Identity: e.Identity, Missing: true}
		if i < 5 {
			state := observation.NativeState(i % 4)
			report = CoverageReport{Identity: e.Identity, Snapshot: e.Selection, CapturedAt: instant, ValidUntil: instant.Add(time.Minute),
				Assessment: observation.Assess(observation.Request{}, observation.NativeSources{
					Logs: state, Audit: state, Notifications: state, Reconciliation: state, Filtering: state})}
		}
		g.Reports = append(g.Reports, report)
	}
	_, p := c.readCoverage(t, g)
	want := v5.SourceCounts{Observed: 1, Degraded: 1, Unavailable: 1, Unknown: 1}
	if p.Peers != population || p.Gaps != population-5 || p.Coverage != (v5.TriageCoverage{
		Missing: population - 4, NotRequested: 4, Logs: want, Audit: want, Notifications: want, Reconciliation: want, Filtering: want}) {
		t.Fatal("incorrect denominator for unreachable and unreported peers")
	}
}
