package alertview

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestForwardFleetSharedObservations(t *testing.T) {
	raw, err := os.ReadFile("../../../../testdata/contracts/v5-enforcement-forward.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Wire, Status, Forward string
		Now                   int64 `json:"now_unix_ms"`
		Earliest              int64 `json:"earliest_unix_ms"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) < 10 {
		t.Fatal("invalid shared observations", err)
	}
	for i, tc := range cases {
		c, f, in := topologySelection(t, 1, time.UnixMilli(tc.Now))
		c.IncludeForward = true
		in[0].Wire = []byte(tc.Wire)
		c.Pins[0].Digest = sha256.Sum256(in[0].Wire)
		c.Pins[0].EarliestUnixMS = tc.Earliest
		page, err := ProjectForward(c, f, in)
		if err != nil || len(page.Rows) != 1 {
			t.Fatal("incomplete page", i, err)
		}
		row := page.Rows[0]
		if row.Status != tc.Status || row.Forward != tc.Forward ||
			(row.Status == Unknown || row.Status == v5.Stale) && (row.Input != "" || row.Ingress != "") {
			t.Fatalf("case %d: unexpected layer result %+v", i, row)
		}
	}
}

const (
	forwardFleetTime = 1800000000000
	forwardFleetWire = `{"schema":"syswarden.enforcement.v2","scope":"nft-input-ingress-forward","captured_unix_ms":1800000000000,"generation":42,"input":"matched","ingress":"matched","forward":"matched"}`
)

func TestForwardFleetMixedRead(t *testing.T) {
	c, f, in := topologySelection(t, 500, time.UnixMilli(forwardFleetTime))
	c.IncludeForward = true
	cases := []struct {
		wire     string
		earliest int64
		want     v5.NativeForwardView
	}{
		{"", 0, v5.NativeForwardView{Status: Unknown, Forward: Unknown}},
		{strings.ReplaceAll(forwardFleetWire, "matched", "missing"), forwardFleetTime,
			v5.NativeForwardView{Status: "unavailable", Input: "missing", Ingress: "missing", Forward: "missing"}},
		{forwardFleetWire, forwardFleetTime - 30000, v5.NativeForwardView{Status: v5.Stale, Forward: v5.Stale}},
		{strings.Replace(forwardFleetWire, `"forward":"matched"`, `"forward":"mismatch"`, 1), forwardFleetTime,
			v5.NativeForwardView{Status: "matched", Input: "matched", Ingress: "matched", Forward: "mismatch"}},
		{forwardFleetWire, forwardFleetTime, v5.NativeForwardView{Status: "matched", Input: "matched", Ingress: "matched", Forward: "matched"}},
	}
	for i := range in {
		tc := cases[i%len(cases)]
		if tc.wire != "" {
			in[i].Wire = []byte(tc.wire)
			c.Pins[i].Digest = sha256.Sum256(in[i].Wire)
			c.Pins[i].EarliestUnixMS = tc.earliest
		}
	}
	page, err := ProjectForward(c, f, in)
	if err != nil || len(page.Rows) != len(in) || page.Access != Authorized || page.Group != "all" ||
		page.SelectionSHA256 != c.Selection.SHA256 || page.ReadAt != c.Now.UTC() {
		t.Fatal("incomplete or misbound page", err)
	}
	for i, row := range page.Rows {
		if row != cases[i%len(cases)].want {
			t.Fatalf("member %d: unexpected layer result %+v", i, row)
		}
	}
}

func TestForwardFleetReadBoundary(t *testing.T) {
	c, f, in := topologySelection(t, 2, time.UnixMilli(forwardFleetTime))
	c.IncludeForward = true
	for i := range in {
		in[i].Wire = []byte(forwardFleetWire)
		c.Pins[i].Digest = sha256.Sum256(in[i].Wire)
		c.Pins[i].EarliestUnixMS = forwardFleetTime
	}
	localOnly := c
	localOnly.IncludeForward = false
	if page, err := ProjectForward(localOnly, f, in); !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(page, ForwardPage{}) {
		t.Fatal("local-only authorization disclosed the forward chain")
	}
	if _, err := ProjectForward(c, f, in); err != nil {
		t.Fatal(err)
	}
	if page, err := ProjectTopology(c, f, in); !errors.Is(err, ErrInvalidView) || !reflect.DeepEqual(page, TopologyPage{}) {
		t.Fatal("v1 projection accepted a forwarding receipt")
	}
	for _, tc := range []struct{ access, want string }{
		{Disabled, Disabled}, {Revoked, Revoked}, {v5.Stale, v5.Stale}, {"unrecognized", Unknown}, {Authorized, v5.Stale},
	} {
		read := c
		read.Access = tc.access
		if tc.access == Authorized {
			read.Now = c.ValidUntil
		}
		page, err := ProjectForward(read, f, in)
		if !errors.Is(err, ErrUnavailable) || !reflect.DeepEqual(page, ForwardPage{Access: tc.want}) {
			t.Fatal("denied page disclosed data", tc.access)
		}
	}

	v1, err := v5.EncodeNativeTopology(v5.NativeTopology{Schema: v5.NativeTopologySchema, Scope: v5.NativeTopologyScope,
		CapturedUnixMS: forwardFleetTime, Generation: 42, Input: "matched", Ingress: "matched"})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*TopologyRead, []TopologyInput){
		"assessment":  func(c *TopologyRead, _ []TopologyInput) { c.Now = c.Now.Add(time.Millisecond) },
		"selection":   func(c *TopologyRead, _ []TopologyInput) { c.Selection.SHA256 = "" },
		"missing pin": func(c *TopologyRead, _ []TopologyInput) { c.Pins = c.Pins[:1] },
		"epoch":       func(c *TopologyRead, _ []TopologyInput) { c.Pins[1].Identity.Epoch = "substitution" },
		"member":      func(_ *TopologyRead, in []TopologyInput) { in[1].Identity = in[0].Identity },
		"ordering":    func(c *TopologyRead, in []TopologyInput) { slices.Reverse(c.Pins); slices.Reverse(in) },
		"omission":    func(_ *TopologyRead, in []TopologyInput) { in[1].Wire = nil },
		"digest": func(_ *TopologyRead, in []TopologyInput) {
			in[1].Wire = []byte(strings.ReplaceAll(forwardFleetWire, "matched", "missing"))
		},
		"scope": func(c *TopologyRead, in []TopologyInput) {
			in[1].Wire = []byte(strings.Replace(forwardFleetWire, "nft-input-ingress-forward", v5.NativeTopologyScope, 1))
			c.Pins[1].Digest = sha256.Sum256(in[1].Wire)
		},
		"v1": func(c *TopologyRead, in []TopologyInput) {
			in[1].Wire = v1
			c.Pins[1].Digest = sha256.Sum256(v1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			read, inputs := c, slices.Clone(in)
			read.Pins = slices.Clone(c.Pins)
			change(&read, inputs)
			page, err := ProjectForward(read, f, inputs)
			if !errors.Is(err, ErrInvalidView) || !reflect.DeepEqual(page, ForwardPage{}) {
				t.Fatal("invalid read disclosed a partial page")
			}
		})
	}
}
