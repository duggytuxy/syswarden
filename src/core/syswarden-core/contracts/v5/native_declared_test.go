package v5

import (
	"bytes"
	"os"
	"testing"
	"time"
)

func TestNativeDeclaredContractPreservesEarlierScopes(t *testing.T) {
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-enforcement-declared.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.TrimSpace(raw)
	r, err := DecodeNativeDeclared(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(r.CapturedUnixMS)
	fresh := r.Evaluate(now, r.CapturedUnixMS-29999)
	if fresh.Status != "matched" || fresh.Declared != "matched" || fresh.Forward != "mismatch" {
		t.Fatal("mixed verdict", fresh)
	}
	for _, bound := range []int64{0, r.CapturedUnixMS - 30000, r.CapturedUnixMS + 1} {
		v := r.Evaluate(now, bound)
		if (v.Status != "unknown" && v.Status != Stale) || v.Input != "" || v.Ingress != "" || v.Declared != v.Status || v.Forward != v.Status {
			t.Fatal("expired evidence", v)
		}
	}
	if _, err := DecodeNativeForward(raw); err == nil {
		t.Fatal("v3 accepted as v2")
	}
	if _, err := DecodeNativeTopology(raw); err == nil {
		t.Fatal("v3 accepted as v1")
	}
	for _, bad := range [][]byte{
		append(bytes.Clone(raw), ' '),
		bytes.Replace(raw, []byte(`"declared":`), []byte(`"declared":"unknown","declared":`), 1),
		bytes.Replace(raw, []byte(`"declared":`), []byte(`"Declared":`), 1),
		bytes.Replace(raw, []byte(`"generation":42`), []byte(`"generation":0`), 1),
		bytes.Replace(raw, []byte(`"input":"matched"`), []byte(`"input":"missing"`), 1),
		bytes.Replace(raw, []byte(`"input":"matched"`), []byte(`"input":"mismatch"`), 1),
	} {
		if _, err := DecodeNativeDeclared(bad); err != ErrNativeTopology {
			t.Fatal("accepted inconsistent receipt")
		}
	}
}

func TestNativeStructureReviewPreservesIndependentFailures(t *testing.T) {
	now := time.UnixMilli(1800000000000).UTC()
	start := now.UnixMilli() - 15000
	for _, tc := range []struct{ input, ingress, forward, declared, local, finding string }{
		{"matched", "matched", "matched", "matched", "matched", "matched"},
		{"matched", "matched", "unknown", "matched", "matched", "unknown"},
		{"matched", "matched", "mismatch", "unknown", "matched", "mismatch"},
		{"matched", "matched", "matched", "mismatch", "matched", "mismatch"},
		{"mismatch", "matched", "missing", "unknown", "degraded", "missing"},
		{"matched", "missing", "mismatch", "matched", "degraded", "missing"},
		{"missing", "missing", "missing", "missing", "unavailable", "missing"},
	} {
		r := NativeDeclared{Schema: NativeDeclaredSchema, Scope: NativeDeclaredScope, CapturedUnixMS: now.UnixMilli(), Generation: 1,
			Input: tc.input, Ingress: tc.ingress, Forward: tc.forward, Declared: tc.declared}
		wire, err := EncodeNativeDeclared(r)
		if err != nil {
			t.Fatal(err)
		}
		before := r.Review(now, start)
		if before.Status != tc.local || before.Finding != tc.finding || before.NativeDeclaredView != r.Evaluate(now, start) ||
			!before.RecheckAt.Equal(now.Add(15*time.Second)) {
			t.Fatal("lost structural finding", tc, before)
		}
		stale := r.Review(before.RecheckAt, start)
		if stale.Finding != Stale || stale.Input != "" || stale.Ingress != "" || stale.Forward != Stale || stale.Declared != Stale || !stale.RecheckAt.IsZero() {
			t.Fatal("stale layers survived", stale)
		}
		if repeated, err := EncodeNativeDeclared(r); err != nil || !bytes.Equal(repeated, wire) {
			t.Fatal("review changed the receipt")
		}
		for _, invalid := range []int64{0, now.UnixMilli() + 1} {
			if got := r.Review(now, invalid); got.Finding != "unknown" || !got.RecheckAt.IsZero() {
				t.Fatal("invalid bound yielded a finding", got)
			}
		}
	}
}
