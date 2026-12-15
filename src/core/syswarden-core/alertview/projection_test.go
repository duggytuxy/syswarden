package alertview

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"syswarden-core/alertmigration"
	v5 "syswarden-core/contracts/v5"
)

var (
	instant = time.Date(2026, 1, 1, 0, 0, 2, 0, time.UTC)
	node    = v5.NodeIdentity{ClusterID: "cluster.fixture", NodeID: "node.fixture.1", Epoch: "epoch.fixture"}
)

func fleetFixture(t *testing.T, ids ...v5.NodeIdentity) v5.FleetState {
	t.Helper()
	return fleetFixtureAt(t, instant, ids...)
}

func fleetFixtureAt(t *testing.T, at time.Time, ids ...v5.NodeIdentity) v5.FleetState {
	t.Helper()
	ref := func(id string) v5.RateReference { return v5.RateReference{Ref: id, SHA256: strings.Repeat("a", 64)} }
	scope, membership, policy := ref("scope"), ref("membership"), ref("policy")
	e := v5.NodeExposureInventoryContext{Scope: scope, Membership: membership, Policy: policy,
		Now: at, MaxReportAge: time.Minute, MaxClassificationAge: time.Minute}
	b := v5.BunkerWebInventoryContext{Scope: scope, Membership: membership, Policy: policy,
		Now: at, MaxReportAge: time.Minute, MaxRegistrationAge: time.Minute, MaxModeAge: time.Minute}
	n := v5.NodeStateInventoryContext{Scope: scope, Membership: membership, Policy: policy,
		Now: at, MaxReportAge: time.Minute}
	var em []v5.NodeExposureInventoryMember
	var bm []v5.BunkerWebInventoryMember
	var nm []v5.NodeStateInventoryMember
	for _, id := range ids {
		em = append(em, v5.NodeExposureInventoryMember{Identity: id})
		bm = append(bm, v5.BunkerWebInventoryMember{Identity: id})
		nm = append(nm, v5.NodeStateInventoryMember{Identity: id})
	}
	exposure, err := v5.ResolveNodeExposureInventory(e, em, nil)
	if err != nil {
		t.Fatal(err)
	}
	partner, err := v5.ResolveBunkerWebInventory(b, bm, nil)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := v5.ResolveNodeStateInventory(n, nm, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := v5.FleetContextBinding{Exposure: e, BunkerWeb: b}
	fc, err := v5.ComposeFleetContext(binding, exposure, partner)
	if err != nil {
		t.Fatal(err)
	}
	f, err := v5.ComposeFleetState(v5.FleetStateBinding{Context: binding, NodeState: n}, fc, nodes)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func selection(t *testing.T, f v5.FleetState, group string, inputs ...Input) (ReadContext, v5.FleetStateView) {
	t.Helper()
	fleet, err := f.Select(group)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := fleet.Reference("alert.selection")
	if err != nil {
		t.Fatal(err)
	}
	c := ReadContext{Access: Authorized, Selection: ref, Now: instant, ValidUntil: instant.Add(time.Minute), MaxAge: time.Minute}
	for _, in := range inputs {
		body, err := v5.EncodeEvent(in.Event)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		c.Pins = append(c.Pins, Pin{Identity: in.Identity, EventID: in.Event.EventID.Value,
			SourceID: in.Event.Provenance.SourceID.Value, SHA256: hex.EncodeToString(sum[:])})
	}
	return c, fleet
}

func native(t *testing.T) Input {
	t.Helper()
	raw, err := os.ReadFile("../contracts/v5/testdata/native-ip.json")
	if err != nil {
		t.Fatal(err)
	}
	e, err := v5.DecodeEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	return Input{Identity: node, Event: e}
}

func redacted(t *testing.T, view View, withheld ...string) {
	t.Helper()
	out, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range withheld {
		if strings.Contains(string(out), value) {
			t.Fatal("view disclosed a withheld value")
		}
	}
}

func reject(t *testing.T, c ReadContext, f v5.FleetStateView, inputs ...Input) {
	t.Helper()
	got, err := Project(c, f, inputs)
	if !errors.Is(err, ErrInvalidView) || !reflect.DeepEqual(got, View{}) {
		t.Fatal("invalid selection or input yielded a partial view", err)
	}
}

func TestAuthorizedOrderQualityAndRetries(t *testing.T) {
	a := native(t)
	a.Event.ObservationCode = v5.Field{State: v5.Partial, Value: "withheld.code"}
	a.Event.EvidenceRef = v5.Field{State: v5.Stale, Value: "withheld.evidence"}
	a.Event.Severity = v5.Field{State: v5.Partial, Value: "high"}
	raw, err := os.ReadFile("../contracts/v5/testdata/native-l2.json")
	if err != nil {
		t.Fatal(err)
	}
	link, err := v5.DecodeEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	// The shared fixtures reuse an event ID. The two clusters are independent.
	b := Input{Identity: node, Event: link}
	b.Identity.ClusterID = "cluster.second"
	c, f := selection(t, fleetFixture(t, node, b.Identity), "needs_classification", a, b, a)
	inputs := []Input{b, a, b}
	got, err := Project(c, f, inputs)
	if err != nil || got.Group != "needs_classification" || got.SelectionSHA256 != c.Selection.SHA256 ||
		got.Access != Authorized || len(got.Rows) != 2 {
		t.Fatal("authorized selection failed", err)
	}
	ip, mac := got.Rows[0], got.Rows[1]
	if ip.Key == "" || ip.Key == mac.Key || ip.ReceiptState != v5.Present || ip.Layer != a.Event.Layer ||
		ip.Severity != a.Event.Severity || ip.ObservationState != v5.Partial || ip.EvidenceRefState != v5.Stale ||
		mac.Layer.Value != "L2" || mac.SubjectKind != "mac" || mac.ObservedAt.State != v5.Missing || mac.ClockQuality != "unknown" {
		t.Fatal("lost node identity or observation quality")
	}
	redacted(t, got, "withheld", "fixture", "cluster.second", a.Event.Subject.Address.Value,
		b.Event.Subject.Address.Value, b.Event.ObservationCode.Value)
	got.Rows[0] = Row{}
	c.Now = c.Now.Add(59 * time.Second)
	again, err := Project(c, f, []Input{a, b})
	if err != nil || len(again.Rows) != 2 || again.Rows[0].Key != ip.Key || again.Rows[0].ReceiptState != v5.Stale ||
		again.Rows[0].Severity != ip.Severity || inputs[1] != a {
		t.Fatal("stale receipt renewed or changed producer facts", err)
	}
}

func TestScopeAndDenial(t *testing.T) {
	a := native(t)
	fleet := fleetFixture(t, node)
	c, all := selection(t, fleet, "all", a)
	other, external := selection(t, fleet, "external", a)
	reject(t, c, external, a)
	reject(t, other, external, a)
	reject(t, c, v5.FleetStateView{}, a)
	for _, id := range []v5.NodeIdentity{
		{ClusterID: "other", NodeID: node.NodeID, Epoch: node.Epoch},
		{ClusterID: node.ClusterID, NodeID: "other", Epoch: node.Epoch},
		{ClusterID: node.ClusterID, NodeID: node.NodeID, Epoch: "old"},
	} {
		in := a
		in.Identity = id
		in.Event.NodeID.Value = id.NodeID
		reject(t, c, all, a, in)
		foreign, _ := selection(t, fleet, "all", in)
		reject(t, foreign, all, in)
	}
	inputs := []Input{a}
	if _, err := Project(c, all, inputs); err != nil {
		t.Fatal(err)
	}
	for access, want := range map[string]string{
		Disabled: Disabled, Revoked: Revoked, "": Unknown, "untrusted": Unknown, v5.Stale: v5.Stale, Authorized: v5.Stale,
	} {
		read := c
		read.Access = access
		if access == Authorized {
			read.Now = read.ValidUntil
		}
		got, err := Project(read, all, inputs)
		if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(got, View{Access: want}) {
			t.Fatal("denied reread disclosed data or lost its state", err)
		}
	}
}

func TestNoPartialResults(t *testing.T) {
	a := native(t)
	b := a
	b.Event.EventID.Value = "second.event"
	fleet := fleetFixture(t, node)
	c, f := selection(t, fleet, "all", a, b)
	reject(t, c, f, a, a)
	for _, change := range []func(*Input){
		func(in *Input) { in.Event.PolicyRef = v5.Field{State: v5.Present, Value: "hidden.change"} },
		func(in *Input) { in.Event.Severity = v5.Field{State: v5.Present, Value: "critical"} },
		func(in *Input) { in.Event.Provenance.SourceID.State = v5.Stale },
		func(in *Input) { in.Event.Layer.Value = "unsupported" },
		func(in *Input) { in.Event.NodeID.Value = "other" },
		func(in *Input) { in.Event.EventID.State = v5.Partial },
	} {
		conflict := b
		change(&conflict)
		reject(t, c, f, a, b, conflict)
	}
	for _, change := range []func(*ReadContext){
		func(r *ReadContext) { r.Pins[0].SHA256 = strings.Repeat("0", 64) },
		func(r *ReadContext) { r.Pins[0].SourceID = "different" },
		func(r *ReadContext) { r.Pins[1].EventID = r.Pins[0].EventID },
		func(r *ReadContext) { r.Selection.SHA256 = strings.Repeat("0", 64) },
		func(r *ReadContext) { r.Now = time.Time{} },
		func(r *ReadContext) { r.Now = instant.Add(-2 * time.Second) },
		func(r *ReadContext) { r.MaxAge = 0 },
	} {
		read, _ := selection(t, fleet, "all", a, b)
		change(&read)
		reject(t, read, f, a, b)
	}
}

func TestMigratedHistory(t *testing.T) {
	raw := []byte("{\"action\":\"BANNED\",\"timestamp\":\"\",\"ip\":\"\",\"jail\":\"L7\",\"payload\":\"withheld\",\"severity\":10}")
	sum := sha256.Sum256(raw)
	start := v5.JournalCursor{JournalID: "journal.fixture", Identity: node, NextSequence: 1, PreviousSHA256: strings.Repeat("0", 64)}
	plan, err := alertmigration.Prepare(start, []alertmigration.Input{{Document: raw, OriginalSHA256: hex.EncodeToString(sum[:]),
		EventID: "event.history", SourceID: "source.history", ReceivedAt: "2025-01-01T00:00:00Z"}})
	if err != nil {
		t.Fatal(err)
	}
	a := Input{Identity: node, Event: plan.Events()[0]}
	c, f := selection(t, fleetFixture(t, node), "all", a)
	got, err := Project(c, f, []Input{a})
	if err != nil || len(got.Rows) != 1 {
		t.Fatal("migrated history unavailable", err)
	}
	row := got.Rows[0]
	if row.Format != "legacy_v4" || row.Layer.State != v5.Unavailable || row.Severity.State != v5.Unavailable ||
		row.ReceiptState != v5.Stale || row.SubjectKind != "unknown" || row.ObservedAt.State != v5.Missing ||
		row.EvidenceRefState != v5.Unavailable || row.ClockQuality != "unknown" {
		t.Fatal("legacy label promoted to current knowledge")
	}
	redacted(t, got, "BANNED", "withheld", "L7", "history", a.Event.Provenance.OriginalSHA256.Value)
	c.Pins[0].SHA256 = a.Event.Provenance.OriginalSHA256.Value
	reject(t, c, f, a)
}

func TestCompletePageBounds(t *testing.T) {
	fleet := fleetFixture(t, node)
	c, f := selection(t, fleet, "all")
	empty, err := Project(c, f, nil)
	if err != nil || empty.Access != Authorized || len(empty.Rows) != 0 {
		t.Fatal("empty authorized page rejected", err)
	}

	a := native(t)
	retries := make([]Input, MaxInputs+1)
	for i := range retries {
		retries[i] = a
	}
	c, f = selection(t, fleet, "all", retries[:MaxInputs]...)
	got, err := Project(c, f, retries[:MaxInputs])
	if err != nil || len(got.Rows) != 1 {
		t.Fatal("bounded duplicate page rejected", err)
	}
	reject(t, c, f, retries...)
	c.Pins = append(c.Pins, c.Pins[0])
	reject(t, c, f, a)
}

func TestMatchingDigestCannotRepairIdentity(t *testing.T) {
	fleet := fleetFixture(t, node)
	for _, change := range []func(*v5.Event){
		func(e *v5.Event) { e.Provenance.SourceID.State = v5.Stale },
		func(e *v5.Event) { e.NodeID.Value = "different.node" },
		func(e *v5.Event) { e.EventID.State = v5.Partial },
	} {
		in := native(t)
		change(&in.Event)
		c, f := selection(t, fleet, "all", in)
		reject(t, c, f, in)
	}
}
