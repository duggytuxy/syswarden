package alertview

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/fleetregistry"
	"syswarden-core/peerread"
)

type triageCase struct {
	now              time.Time
	auth             peerread.Authorization
	reader           *peerread.Reader
	rows             []peerread.Row
	fleet            v5.FleetStateView
	grant            TriageGrant
	inputs           []Input
	beforeSign       func(*v5.NodeSnapshot)
	beforePeerLookup func()
}

func (c *triageCase) collector(t *testing.T, key *ecdsa.PrivateKey, index int, reachable bool) peerread.Report {
	t.Helper()
	p := &c.auth.Peers[index]
	p.Sequence, p.IssuedAt = 1, c.now
	stamp := v5.Field{State: v5.Present, Value: c.now.Format(time.RFC3339Nano)}
	missing := v5.Field{State: v5.Missing}
	s := v5.NodeSnapshot{Schema: v5.NodeSnapshotSchema, Identity: p.Member.Identity, CollectorID: c.auth.Trust.CollectorID,
		SnapshotID: "selected", CollectedAt: stamp.Value, ValidUntil: c.now.Add(time.Minute).Format(time.RFC3339Nano),
		Reachability: "reachable", LastSuccessfulContact: stamp, ObservedAt: stamp,
		ClockQuality: v5.Field{State: v5.Present, Value: "synchronized"}, AgentVersion: missing,
		PolicyRef: missing, ControlRef: missing, IntegrationRef: missing}
	if index != 0 {
		s.SnapshotID = "report." + p.Member.Identity.NodeID
	}
	if !reachable {
		s.Reachability = "unreachable"
		s.LastSuccessfulContact, s.ObservedAt, s.ClockQuality = missing, missing, missing
	}
	if c.beforeSign != nil {
		c.beforeSign(&s)
	}
	doc, err := v5.EncodeNodeSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := v5.NodeSnapshotSHA256(s)
	if err != nil {
		t.Fatal(err)
	}
	p.Member.Selection = v5.NodeStateSelection{SHA256: hash, CollectorID: s.CollectorID, SnapshotID: s.SnapshotID}
	body, err := json.Marshal(struct {
		Trust peerread.Trust
		Peer  peerread.Peer
	}{c.auth.Trust, *p})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("syswarden.peer-read.v1\x00"), body...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return peerread.Report{Document: doc, Signature: sig}
}

// By default sign only the first member's collector statement. Keep all
// other members in the denominator even without events or reports.
func (c *triageCase) enroll(t *testing.T, ids ...v5.NodeIdentity) {
	t.Helper()
	c.enrollReports(t, ids, true)
}

func (c *triageCase) enrollReports(t *testing.T, ids []v5.NodeIdentity, reachable ...bool) {
	t.Helper()
	ref := func(s string) v5.RateReference { return v5.RateReference{Ref: s, SHA256: strings.Repeat("a", 64)} }
	g := v5.NodeRegistryGeneration{Schema: v5.NodeRegistryGenerationSchema, GenerationID: "generation", AuthorityID: "registry", LineageID: "lineage", Policy: ref("policy"), ClientTrust: ref("bundle"), Administration: ref("admin")}
	gr, err := g.Reference()
	if err != nil {
		t.Fatal(err)
	}
	var members []v5.NodeAdmissionMember
	for _, id := range ids {
		members = append(members, v5.NodeAdmissionMember{Identity: id, Status: "active"})
	}
	registry, err := v5.BuildNodeAdmissionRegistry("registry", v5.NodeAdmissionRegistryBinding{Registry: gr, Policy: g.Policy}, members)
	if err != nil {
		t.Fatal(err)
	}
	cp := v5.NodeRegistryCheckpoint{Schema: v5.NodeRegistryCheckpointSchema, CheckpointID: "first", AuthorityID: g.AuthorityID, LineageID: g.LineageID, Sequence: "1", PreviousSHA256: strings.Repeat("0", 64), Generation: gr, Snapshot: registry.Reference(), State: "active"}
	cr, err := cp.Reference()
	if err != nil {
		t.Fatal(err)
	}
	c.auth = peerread.Authorization{Trust: peerread.Trust{Revision: 2, Scope: ref("scope"), CollectorID: "collector", ValidFrom: c.now.Add(-time.Hour), ValidUntil: c.now.Add(time.Hour), MaxReportAge: 40 * time.Second,
		Expected: v5.NodeRegistryContinuityContext{AuthorityID: g.AuthorityID, LineageID: g.LineageID, Generation: gr, Checkpoint: cr}},
		Snapshot: fleetregistry.Snapshot{Generation: g, Checkpoint: cp, Registry: registry}}
	for _, id := range ids {
		c.auth.Peers = append(c.auth.Peers, peerread.Peer{Member: v5.NodeStateInventoryMember{Identity: id}})
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	c.auth.Trust.CollectorKey = [91]byte(der)
	reports := make(map[v5.NodeIdentity]peerread.Report)
	for i, ok := range reachable {
		reports[ids[i]] = c.collector(t, key, i, ok)
	}
	c.reader, err = peerread.New(func() (peerread.Authorization, error) {
		if c.beforePeerLookup != nil {
			c.beforePeerLookup()
		}
		return c.auth, nil
	}, func() time.Time { return c.now },
		func(_ context.Context, id v5.NodeIdentity) (peerread.Report, error) {
			report, ok := reports[id]
			if !ok {
				return peerread.Report{}, peerread.ErrDisconnected
			}
			return report, nil
		}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.rows, err = c.reader.Refresh(t.Context())
	if err != nil || len(c.rows) != len(ids) || c.rows[0].CurrentUntil() != c.now.Add(40*time.Second) {
		t.Fatal("collector fixture", err)
	}
}

func triageFixture(t *testing.T) *triageCase {
	t.Helper()
	other := node
	other.NodeID = "node.fixture.2"
	c := &triageCase{now: instant}
	c.enroll(t, other, node)
	a := native(t)
	a.Event.Severity = v5.Field{State: v5.Present, Value: "high"}
	b := a
	b.Event.EventID.Value = "earlier"
	b.Event.ReceivedAt = instant.Add(-time.Minute).Format(time.RFC3339Nano)
	raw, err := os.ReadFile("../contracts/v5/testdata/native-l2.json")
	if err != nil {
		t.Fatal(err)
	}
	link, err := v5.DecodeEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	link.EventID.Value = "link"
	web := a
	web.Event.EventID.Value = "request"
	web.Event.Layer.Value = "L7"
	web.Event.Severity = v5.Field{State: v5.Partial, Value: "critical"}
	web.Event.ObservationCode.Value = "request_observed"
	c.inputs = []Input{a, {Identity: node, Event: link}, web, b, a}
	c.grant = TriageGrant{Scope: c.auth.Trust.Scope, PeerRevision: 2, Revision: 7, AllowGrouping: true}
	c.grant.Page, c.fleet = selection(t, fleetFixture(t, node, other), "all", c.inputs...)
	return c
}

func (c *triageCase) current() (TriageGrant, error) { return c.grant, nil }

func (c *triageCase) read(t *testing.T) ([]byte, v5.Triage) {
	t.Helper()
	raw, err := ReadTriage(c.reader, c.rows, c.current, c.fleet, c.inputs)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := v5.DecodeTriage(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, frame
}

func TestTriageSignedPage(t *testing.T) {
	c := triageFixture(t)
	raw, page := c.read(t)
	if page.Gaps != 1 || page.Peers != 2 || page.At != instant.Unix() || page.Until != instant.Unix()+40 || len(page.Events) != 4 {
		t.Fatal("wrong report coverage, lifetime or event count")
	}
	a, l, w, b := page.Events[0], page.Events[1], page.Events[2], page.Events[3]
	if a.Bucket != b.Bucket || a.EventRef == b.EventRef || a.Receipt != "present" || b.Receipt != "stale" || l.Layer != "L2" || w.Layer != "L7" || w.Severity != "partial/critical" {
		t.Fatal("lost observation qualifiers")
	}
	for _, hidden := range []string{node.ClusterID, node.NodeID, node.Epoch, c.inputs[0].Event.Subject.Address.Value, c.inputs[1].Event.Subject.Address.Value,
		c.inputs[0].Event.Provenance.SourceID.Value, c.inputs[0].Event.ObservationCode.Value, c.inputs[0].Event.EventID.Value} {
		if bytes.Contains(raw, []byte(hidden)) {
			t.Fatal("disclosed private field")
		}
	}
	slices.Reverse(c.inputs)
	again, _ := c.read(t)
	if !bytes.Equal(again, raw) {
		t.Fatal("input order changed the independently selected page")
	}
	golden, err := os.ReadFile("testdata/triage.json")
	if err != nil || !bytes.Equal(golden, raw) {
		t.Fatal("unexpected shared triage frame", err)
	}
}

func TestTriageBoundaryAndRetries(t *testing.T) {
	c := triageFixture(t)
	c.now = instant.Add(40 * time.Second)
	_, p := c.read(t)
	if p.Gaps != 2 || p.Until != instant.Unix()+59 {
		t.Fatal("expired report should count as a gap")
	}
	c.now = instant.Add(59 * time.Second)
	_, p = c.read(t)
	if p.Until != instant.Unix()+60 || p.Events[0].Receipt != "stale" {
		t.Fatal("receipt did not age at delivery")
	}
	c.now = instant.Add(time.Minute)
	if raw, err := ReadTriage(c.reader, c.rows, c.current, c.fleet, c.inputs); !errors.Is(err, ErrUnavailable) || raw != nil {
		t.Fatal("expired page disclosed")
	}
	c = triageFixture(t)
	c.grant.Page.Pins = nil
	c.inputs = nil
	_, p = c.read(t)
	if p.Events == nil || len(p.Events) != 0 || p.Gaps != 1 {
		t.Fatal("empty page dropped its report gaps")
	}
}

func TestTriageScopeBinding(t *testing.T) {
	c := triageFixture(t)
	for _, scope := range []v5.RateReference{
		{Ref: "changed", SHA256: c.grant.Scope.SHA256},
		{Ref: c.grant.Scope.Ref, SHA256: strings.Repeat("b", 64)},
	} {
		if c.fleet.InScope(scope) {
			t.Fatal("mismatched fleet scope accepted")
		}
	}
	if (v5.FleetStateView{}).InScope(v5.RateReference{}) {
		t.Fatal("empty scope accepted")
	}
}

func TestTriageAuthorityAndInputs(t *testing.T) {
	for label, alter := range map[string]func(*triageCase){
		"correlation denied": func(c *triageCase) { c.grant.AllowGrouping = false },
		"scope":              func(c *triageCase) { c.grant.Scope.Ref = "changed" },
		"peer revision":      func(c *triageCase) { c.grant.PeerRevision++ },
		"extra peer":         func(c *triageCase) { c.grant.Page, c.fleet = selection(t, fleetFixture(t, node), "all", c.inputs...) },
		"different epoch": func(c *triageCase) {
			other := c.auth.Peers[0].Member.Identity
			other.Epoch = "later"
			c.grant.Page, c.fleet = selection(t, fleetFixture(t, node, other), "all", c.inputs...)
		},
		"short batch":       func(c *triageCase) { c.rows = c.rows[:1] },
		"late assessment":   func(c *triageCase) { c.grant.Page.Now = instant.Add(time.Nanosecond) },
		"substituted retry": func(c *triageCase) { c.inputs[len(c.inputs)-1].Event.Subject.Address.Value = "192.0.2.77" },
		"missing event":     func(c *triageCase) { c.inputs = slices.Delete(c.inputs, 1, 2) },
		"fractional expiry": func(c *triageCase) { c.grant.Page.ValidUntil = instant.Add(time.Millisecond) },
	} {
		t.Run(label, func(t *testing.T) {
			c := triageFixture(t)
			alter(c)
			if raw, err := ReadTriage(c.reader, c.rows, c.current, c.fleet, c.inputs); err == nil || raw != nil {
				t.Fatal("invalid batch disclosed")
			}
		})
	}
}

func TestTriageReauthorization(t *testing.T) {
	for label, alter := range map[string]func(*triageCase){
		"revocation":           func(c *triageCase) { c.grant.Page.Access = Revoked },
		"peer change":          func(c *triageCase) { c.auth.Trust.Revision++ },
		"revision":             func(c *triageCase) { c.grant.Revision++ },
		"reused grant storage": func(c *triageCase) { c.grant.Page.Pins[0].EventID = "different" },
		"clock rollback":       func(c *triageCase) { c.now = c.now.Add(-time.Nanosecond) },
		"new refresh": func(c *triageCase) {
			if _, err := c.reader.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(label, func(t *testing.T) {
			c := triageFixture(t)
			calls := 0
			current := func() (TriageGrant, error) {
				calls++
				if calls == 2 {
					alter(c)
				}
				return c.current()
			}
			if raw, err := ReadTriage(c.reader, c.rows, current, c.fleet, c.inputs); err == nil || raw != nil || calls != 2 {
				t.Fatal("change during read disclosed events")
			}
		})
	}
}

func TestTriageGroupBoundaries(t *testing.T) {
	c := triageFixture(t)
	a, b := c.inputs[0], c.inputs[3]
	uncertain := a
	uncertain.Event.ObservationCode = v5.Field{State: v5.Missing}
	missing := uncertain
	missing.Event.EventID.Value = "also.unknown"
	source := b
	source.Event.EventID.Value = "another.sensor"
	source.Event.Provenance.SourceID.Value = "other"
	remote := a
	remote.Identity = c.auth.Peers[0].Member.Identity
	remote.Event.NodeID.Value = remote.Identity.NodeID
	other := a
	other.Event.EventID.Value = "lower"
	other.Event.Severity.Value = "low"
	c.inputs = []Input{a, b, uncertain, missing, source, remote, other}
	c.inputs[2].Event.EventID.Value = "unknown"
	c.grant.Page, c.fleet = selection(t, fleetFixture(t, node, remote.Identity), "all", c.inputs...)
	_, page := c.read(t)
	buckets := map[string]int{}
	for _, event := range page.Events {
		buckets[event.Bucket]++
	}
	if len(buckets) != 6 || buckets[page.Events[0].Bucket] != 2 {
		t.Fatal("unrelated observations grouped")
	}
}
