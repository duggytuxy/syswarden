package v5

import (
	"bytes"
	"testing"
)

func TestCloudflareChangesBalancesBothSidesOfLastExport(t *testing.T) {
	r := CloudflareChanges{Schema: CloudflareChangesSchema, Exports: 2, Deliveries: 5, NewRecords: 4, Repeats: 1, Previous: 3, Retained: 1, New: 1, Completed: 1, Gaps: 1, Ambiguous: 1, Current: 3}
	wire, e := EncodeCloudflareChanges(r)
	if got, err := DecodeCloudflareChanges(wire); e != nil || err != nil || got != r {
		t.Fatal(got, e, err)
	}
	for _, change := range []func(*CloudflareChanges){
		func(v *CloudflareChanges) { v.Exports = 1 }, func(v *CloudflareChanges) { v.Exports = 9 },
		func(v *CloudflareChanges) { v.Schema += "x" }, func(v *CloudflareChanges) { v.Previous++ },
		func(v *CloudflareChanges) { v.Current-- }, func(v *CloudflareChanges) { v.Gaps = -1; v.Ambiguous += 2 },
		func(v *CloudflareChanges) { v.NewRecords--; v.Repeats++ }, func(v *CloudflareChanges) { v.Repeats++ },
		func(v *CloudflareChanges) { v.Previous = 256; v.Retained = 254; v.Current = 256 },
		func(v *CloudflareChanges) { v.Deliveries = 257; v.NewRecords = 256 },
	} {
		bad := r
		change(&bad)
		if b, err := EncodeCloudflareChanges(bad); err == nil || b != nil {
			t.Fatal("accepted inconsistent report", bad)
		}
	}
	for _, bad := range [][]byte{wire[:len(wire)-1], append([]byte(" "), wire...), bytes.Repeat(wire, 2),
		bytes.Replace(wire, []byte("{"), []byte(`{"exports":2,`), 1),
		bytes.Replace(wire, []byte("{"), []byte(`{"ip":"hidden",`), 1)} {
		if got, err := DecodeCloudflareChanges(bad); err == nil || got != (CloudflareChanges{}) {
			t.Fatal("accepted noncanonical report")
		}
	}
}
