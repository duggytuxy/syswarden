package alertview

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func topologySelection(t *testing.T, size int, at time.Time) (TopologyRead, v5.FleetStateView, []TopologyInput) {
	t.Helper()
	nodes := make([]v5.NodeIdentity, size)
	for i := range nodes {
		nodes[i] = node
		nodes[i].NodeID = fmt.Sprintf("node.%04d", i)
	}
	f, err := fleetFixtureAt(t, at, nodes...).Select("all")
	if err != nil {
		t.Fatal(err)
	}
	ref, err := f.Reference("topology.selection")
	if err != nil {
		t.Fatal(err)
	}
	c := TopologyRead{Access: Authorized, Selection: ref, Now: at, ValidUntil: at.Add(time.Minute)}
	var in []TopologyInput
	for _, m := range f.Entries() {
		id := m.NodeState.Identity
		c.Pins = append(c.Pins, TopologyPin{Identity: id})
		in = append(in, TopologyInput{Identity: id})
	}
	return c, f, in
}

func TestTopologyFleetAllSelectedMembers(t *testing.T) {
	raw, err := os.ReadFile("../../../../testdata/contracts/v5-enforcement.json")
	var cases []struct {
		Wire   string
		Status string
		Now    int64 `json:"now_unix_ms"`
	}
	if err != nil || json.Unmarshal(raw, &cases) != nil || len(cases) != 15 {
		t.Fatal("missing shared observations", err)
	}
	for _, tc := range cases {
		c, f, in := topologySelection(t, 500, time.UnixMilli(tc.Now))
		c.ValidUntil = c.Now.Add(10 * time.Second)
		for i := range in {
			if i%2 == 0 {
				continue
			}
			in[i].Wire = []byte(tc.Wire)
			c.Pins[i].Digest = sha256.Sum256(in[i].Wire)
			c.Pins[i].EarliestUnixMS = min(tc.Now, 1800000000000)
		}
		page, err := ProjectTopology(c, f, in)
		if err != nil || len(page.Rows) != 500 || page.Access != Authorized || page.Group != "all" || page.SelectionSHA256 != c.Selection.SHA256 {
			t.Fatal("incomplete page", err)
		}
		for i, row := range page.Rows {
			status := tc.Status
			if i%2 == 0 {
				status = Unknown
			}
			if row.Status != status || (status == Unknown || status == v5.Stale) && (row.Input != "" || row.Ingress != "") {
				t.Fatal("misleading layer or silently omitted member", i)
			}
		}
	}
}

func TestTopologyFleetReauthorizes(t *testing.T) {
	c, f, in := topologySelection(t, 2, instant)
	if _, err := ProjectTopology(c, f, in); err != nil {
		t.Fatal(err)
	}
	for _, access := range []string{Revoked, Disabled, "", v5.Stale, Authorized} {
		read := c
		read.Access = access
		if access == Authorized {
			read.Now = c.ValidUntil
		}
		page, err := ProjectTopology(read, f, in)
		want := access
		if want == "" {
			want = Unknown
		}
		if access == Authorized {
			want = v5.Stale
		}
		if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(page, TopologyPage{Access: want}) {
			t.Fatal("denied page disclosed data")
		}
	}
}

func TestTopologyFleetNoPartialOrUnpinnedPage(t *testing.T) {
	c, f, in := topologySelection(t, 2, instant)
	data, err := v5.EncodeNativeTopology(v5.NativeTopology{Schema: v5.NativeTopologySchema, Scope: v5.NativeTopologyScope, CapturedUnixMS: instant.UnixMilli(), Generation: 15, Input: "matched", Ingress: "missing"})
	if err != nil {
		t.Fatal(err)
	}
	in[1].Wire = data
	c.Pins[1].Digest = sha256.Sum256(data)
	c.Pins[1].EarliestUnixMS = instant.UnixMilli()
	if page, err := ProjectTopology(c, f, in); err != nil || page.Rows[1].Status != "degraded" {
		t.Fatal(err)
	}
	for _, change := range []func(*TopologyRead, []TopologyInput){
		func(c *TopologyRead, _ []TopologyInput) { c.Now = c.Now.Add(time.Millisecond) },
		func(c *TopologyRead, _ []TopologyInput) { c.Pins[0].EarliestUnixMS = 1 },
		func(c *TopologyRead, _ []TopologyInput) { c.Selection.SHA256 = "" }, func(c *TopologyRead, _ []TopologyInput) { c.Now = time.Time{} },
		func(c *TopologyRead, _ []TopologyInput) { c.Pins = c.Pins[:1] },
		func(c *TopologyRead, _ []TopologyInput) { c.Pins[1].Identity.Epoch = "substitution" },
		func(_ *TopologyRead, in []TopologyInput) { in[0].Wire = data },
		func(_ *TopologyRead, in []TopologyInput) { in[1].Wire = nil },
		func(_ *TopologyRead, in []TopologyInput) { in[1].Identity = in[0].Identity },
		func(c *TopologyRead, in []TopologyInput) {
			in[1].Wire = []byte("{}")
			c.Pins[1].Digest = sha256.Sum256(in[1].Wire)
		},
		func(c *TopologyRead, in []TopologyInput) {
			in[1].Wire = make([]byte, v5.MaxNativeTopologyBytes+1)
			c.Pins[1].Digest = sha256.Sum256(in[1].Wire)
		},
		func(c *TopologyRead, in []TopologyInput) { slices.Reverse(in); slices.Reverse(c.Pins) },
	} {
		r, x := c, slices.Clone(in)
		r.Pins = slices.Clone(c.Pins)
		change(&r, x)
		page, err := ProjectTopology(r, f, x)
		if !errors.Is(err, ErrInvalidView) || !reflect.DeepEqual(page, TopologyPage{}) {
			t.Fatal("partial or ambiguous result")
		}
	}
}
