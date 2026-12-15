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

func TestNativeTopologySharedClockAndScope(t *testing.T) {
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-enforcement.json")
	var cases []struct {
		Wire   string
		Now    int64 `json:"now_unix_ms"`
		Status string
	}
	if err != nil || json.Unmarshal(raw, &cases) != nil || len(cases) != 15 {
		t.Fatal("shared topology cases", err)
	}
	for _, test := range cases {
		r, err := DecodeNativeTopology([]byte(test.Wire))
		if err != nil {
			t.Fatal(err)
		}
		v := r.Evaluate(time.UnixMilli(test.Now), min(test.Now, r.CapturedUnixMS))
		if v.Status != test.Status {
			t.Fatalf("expected %s, got %s", test.Status, v.Status)
		}
		if test.Status == "stale" || test.Status == "unknown" {
			if v.Input != "" || v.Ingress != "" {
				t.Fatal("expired layer surfaced")
			}
		} else if v.Input != r.Input || v.Ingress != r.Ingress {
			t.Fatal("lost partial layer")
		}
		if r.Evaluate(time.Time{}, 1).Status != "unknown" {
			t.Fatal("invalid clock")
		}
	}
}

func TestNativeTopologyRejectsAmbiguousReceipts(t *testing.T) {
	base := NativeTopology{NativeTopologySchema, NativeTopologyScope, 1, 42, "matched", "matched"}
	wire, err := EncodeNativeTopology(base)
	if err != nil {
		t.Fatal(err)
	}
	s := string(wire)
	for _, changed := range []string{"", "null", "{}", s + s, s + "\n", strings.Repeat(" ", MaxNativeTopologyBytes) + s,
		strings.Replace(s, ".v1", ".v2", 1), strings.Replace(s, NativeTopologyScope, "all", 1),
		strings.Replace(s, `"generation":42,`, "", 1), strings.Replace(s, "42", "4294967296", 1),
		strings.Replace(s, "42", "0", 1), strings.Replace(s, "42", "-1", 1), strings.Replace(s, "42", "42.0", 1),
		strings.Replace(s, ":1,", ":0,", 1), strings.Replace(s, ":1,", ":253402300800000,", 1),
		strings.Replace(s, "matched", "unknown", 1), strings.Replace(s, "matched", "effective", 1),
		strings.Replace(s, "input", "INPUT", 1), strings.Replace(s, `"input"`, `"input":"missing","input"`, 1),
		strings.Replace(s, `"scope"`, `"action":"verified","scope"`, 1)} {
		if r, err := DecodeNativeTopology([]byte(changed)); !errors.Is(err, ErrNativeTopology) || r != (NativeTopology{}) || r.Evaluate(time.Now(), 1).Status != "unknown" {
			t.Fatal("invalid receipt accepted")
		}
	}
}

func FuzzNativeTopology(f *testing.F) {
	b, _ := EncodeNativeTopology(NativeTopology{NativeTopologySchema, NativeTopologyScope, 1, 1, "matched", "missing"})
	f.Add(b)
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := DecodeNativeTopology(data)
		if err != nil {
			if r != (NativeTopology{}) {
				t.Fatal("partial result")
			}
			return
		}
		again, err := EncodeNativeTopology(r)
		if err != nil || !bytes.Equal(data, again) {
			t.Fatal("non-canonical receipt")
		}
	})
}

func TestNativeTopologyRequiresTrustedTime(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	r := NativeTopology{NativeTopologySchema, NativeTopologyScope, now.UnixMilli() - 10, 42, "matched", "matched"}
	for earliest, status := range map[int64]string{0: "unknown", -1: "unknown", now.UnixMilli() + 1: "unknown", now.UnixMilli() - 50000: "stale", now.UnixMilli() - 30000: "stale", now.UnixMilli() - 29999: "matched"} {
		got := r.Evaluate(now, earliest)
		if got.Status != status || status != "matched" && got.Input != "" {
			t.Fatal("untrusted remote clock promoted a result", got.Status)
		}
	}
}
