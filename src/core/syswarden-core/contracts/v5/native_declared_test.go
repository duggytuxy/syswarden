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
