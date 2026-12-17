package v5

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestForwardSharedClockAndScope(t *testing.T) {
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-enforcement-forward.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Wire     string `json:"wire"`
		Now      int64  `json:"now_unix_ms"`
		Earliest int64  `json:"earliest_unix_ms"`
		Status   string `json:"status"`
		Forward  string `json:"forward"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) < 10 {
		t.Fatalf("shared forward cases: count %d, error %v", len(cases), err)
	}
	for i, test := range cases {
		r, err := DecodeNativeForward([]byte(test.Wire))
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		want := NativeForwardView{Status: test.Status, Forward: test.Forward}
		if test.Status != Stale && test.Status != "unknown" {
			want.Input, want.Ingress = r.Input, r.Ingress
		}
		if got := r.Evaluate(time.UnixMilli(test.Now), test.Earliest); got != want {
			t.Fatalf("case %d: got %+v, want %+v", i, got, want)
		}
	}
}

func TestForwardPreservesLocalStatus(t *testing.T) {
	now := time.UnixMilli(1)
	unknown := NativeForwardView{Status: "unknown", Forward: "unknown"}
	layers := []string{"matched", "mismatch", "missing"}
	for _, input := range layers {
		for _, ingress := range layers {
			local := NativeTopology{NativeTopologySchema, NativeTopologyScope, 1, 42, input, ingress}
			status := local.Evaluate(now, 1).Status
			for _, forward := range []string{"matched", "mismatch", "missing", "unknown"} {
				r := NativeForward{NativeForwardSchema, NativeForwardScope, 1, 42, input, ingress, forward}
				wire, err := EncodeNativeForward(r)
				if input == "missing" && forward != "missing" {
					if !errors.Is(err, ErrNativeTopology) || wire != nil || r.Evaluate(now, 1) != unknown {
						t.Fatalf("absent table allowed forward %s", forward)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				decoded, err := DecodeNativeForward(wire)
				want := NativeForwardView{status, input, ingress, forward}
				if err != nil || decoded != r || decoded.Evaluate(now, 1) != want {
					t.Fatalf("expected independent layers %+v", want)
				}
			}
		}
	}
}

func TestForwardRejectsAmbiguousReceipts(t *testing.T) {
	const wire = `{"schema":"syswarden.enforcement.v2","scope":"nft-input-ingress-forward","captured_unix_ms":1,"generation":42,"input":"matched","ingress":"matched","forward":"missing"}`
	r := NativeForward{NativeForwardSchema, NativeForwardScope, 1, 42, "matched", "matched", "missing"}
	if got, err := EncodeNativeForward(r); err != nil || !bytes.Equal(got, []byte(wire)) {
		t.Fatal("v2 canonical wire changed")
	}
	v1, err := EncodeNativeTopology(r.localTopology())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeNativeTopology([]byte(wire)); !errors.Is(err, ErrNativeTopology) || got != (NativeTopology{}) {
		t.Fatal("v1 accepted a v2 receipt")
	}
	change := func(old, replacement string) string { return strings.Replace(wire, old, replacement, 1) }
	for i, bad := range []string{
		"", "null", "{}", string(v1), wire + wire, wire + "\n", strings.Repeat(" ", MaxNativeTopologyBytes+1-len(wire)) + wire,
		change(NativeForwardSchema, NativeTopologySchema), change(NativeForwardScope, NativeTopologyScope),
		change(`,"forward":"missing"`, ""), change(`"forward"`, `"Forward"`),
		change(`"forward"`, `"forward":"matched","forward"`), change(`"forward"`, `"extra":1,"forward"`),
		change(`"ingress":"matched","forward":"missing"`, `"forward":"missing","ingress":"matched"`),
		change("42", "-1"), change("42", "4294967296"), change("42", "42.0"), change("42", "0"),
		change(":1,", ":0,"), change(":1,", ":253402300800000,"),
		change("matched", "unknown"), change("missing", "stale"), change("missing", "effective"),
		change(`"missing"`, "null"), change("missing", `m\u0069ssing`),
	} {
		if got, err := DecodeNativeForward([]byte(bad)); !errors.Is(err, ErrNativeTopology) || got != (NativeForward{}) {
			t.Fatalf("accepted malformed receipt %d", i)
		}
	}
}

func TestForwardRequiresCoherentGeneration(t *testing.T) {
	r := NativeForward{NativeForwardSchema, NativeForwardScope, 1, 0, "unknown", "unknown", "unknown"}
	valid, err := EncodeNativeForward(r)
	if err != nil {
		t.Fatal(err)
	}
	missing := bytes.Replace(valid, []byte(`"generation":0,`), nil, 1)
	if _, err := DecodeNativeForward(missing); !errors.Is(err, ErrNativeTopology) {
		t.Fatal("omitted generation became an explicit zero")
	}
	for _, layer := range []*string{&r.Input, &r.Ingress, &r.Forward} {
		*layer = "matched"
		wire, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecodeNativeForward(wire); !errors.Is(err, ErrNativeTopology) || got != (NativeForward{}) {
			t.Fatal("generation zero accepted an observed layer")
		}
		*layer = "unknown"
	}
	r = NativeForward{NativeForwardSchema, NativeForwardScope, 1, 42, "missing", "matched", "matched"}
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeNativeForward(wire); !errors.Is(err, ErrNativeTopology) {
		t.Fatal("absent table accepted a matched forward layer")
	}
}

func TestForwardTrustedWindow(t *testing.T) {
	r := NativeForward{NativeForwardSchema, NativeForwardScope, 60000, 42, "matched", "matched", "matched"}
	unknown := NativeForwardView{Status: "unknown", Forward: "unknown"}
	stale := NativeForwardView{Status: Stale, Forward: Stale}
	fresh := NativeForwardView{"matched", "matched", "matched", "matched"}
	for _, test := range []struct {
		now, earliest int64
		want          NativeForwardView
	}{
		{59999, 59999, unknown}, {60000, 0, unknown}, {60000, -1, unknown}, {60000, 60001, unknown},
		{60000, 30000, stale}, {60000, 30001, fresh}, {89999, 60000, fresh}, {90000, 90000, stale},
		{253402300800000, 60000, unknown},
	} {
		if got := r.Evaluate(time.UnixMilli(test.now), test.earliest); got != test.want {
			t.Fatalf("now %d earliest %d: got %+v, want %+v", test.now, test.earliest, got, test.want)
		}
	}
}
