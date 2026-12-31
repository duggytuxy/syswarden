package v5

import (
	"bytes"
	"testing"
)

func TestCloudflareReplayCanonicalCounts(t *testing.T) {
	r := CloudflareReplay{Schema: CloudflareReplaySchema, Exports: 8, Deliveries: 2048, Unique: 2048, Groups: 2048, Blocks: 2048, Clients: 1024, Repeated: 1024}
	raw, err := EncodeCloudflareReplay(r)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeCloudflareReplay(raw); err != nil || got != r {
		t.Fatal(got, err)
	}
	for _, wire := range [][]byte{raw[:len(raw)-1], append([]byte(" "), raw...), append(bytes.Clone(raw), '\n'), bytes.Replace(raw, []byte("{"), []byte("{\"groups\":2048,"), 1), bytes.Repeat([]byte(" "), 513)} {
		if got, err := DecodeCloudflareReplay(wire); err == nil || got != (CloudflareReplay{}) {
			t.Fatal("noncanonical report")
		}
	}
	for _, edit := range []func(*CloudflareReplay){
		func(x *CloudflareReplay) { x.Schema = "" },
		func(x *CloudflareReplay) { x.Exports = 9 },
		func(x *CloudflareReplay) { x.Exports = 1 },
		func(x *CloudflareReplay) { x.Unique-- },
		func(x *CloudflareReplay) { x.Prior = -1; x.Within++ },
		func(x *CloudflareReplay) { x.Blocks--; x.Gaps++ },
		func(x *CloudflareReplay) { x.Blocks--; x.Ambiguous++ },
		func(x *CloudflareReplay) { x.Groups-- },
		func(x *CloudflareReplay) { x.Repeated++ },
		func(x *CloudflareReplay) { x.Clients++ },
		func(x *CloudflareReplay) { x.Clients = 0; x.Repeated = 0 },
		func(x *CloudflareReplay) { x.Deliveries++; x.Within++ },
		func(x *CloudflareReplay) {
			*x = CloudflareReplay{Schema: r.Schema, Exports: 8, Deliveries: 9, Unique: 1, Groups: 1, Missing: 1, Prior: 8}
		},
		func(x *CloudflareReplay) {
			*x = CloudflareReplay{Schema: r.Schema, Exports: 8, Deliveries: 8, Unique: 1, Groups: 1, Missing: 1, Within: 7}
		},
	} {
		bad := r
		edit(&bad)
		if raw, err := EncodeCloudflareReplay(bad); err == nil || raw != nil {
			t.Fatal(bad)
		}
	}
}
