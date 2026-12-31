package v5

import (
	"strings"
	"testing"
)

func TestCloudflareChainContract(t *testing.T) {
	r := CloudflareChains{Schema: CloudflareChainsSchema, Unique: 512, Groups: 256, Block: 256, Resolved: 256}
	const wire = `{"schema":"syswarden.cloudflare-chains.v1","unique_records":512,"duplicate_deliveries":0,"groups":256,"ambiguous_index":0,"missing_final":0,"index_gap":0,"final_block":256,"other_final":0,"gaps_resolved_in_second_export":256}` + "\n"
	got, err := EncodeCloudflareChains(r)
	if err != nil || string(got) != wire {
		t.Fatal("wire drift", err)
	}
	decoded, err := DecodeCloudflareChains(got)
	if err != nil || decoded != r {
		t.Fatal("lost canonical counts", err)
	}
	for _, change := range []func(*CloudflareChains){
		func(c *CloudflareChains) { c.Schema += "1" },
		func(c *CloudflareChains) { c.Duplicates = 1 },
		func(c *CloudflareChains) { c.Unique = 511 },
		func(c *CloudflareChains) { c.Resolved = 257 },
		func(c *CloudflareChains) { c.Block--; c.Gaps++ },
		func(c *CloudflareChains) { c.Groups-- },
		func(c *CloudflareChains) { c.Block++; c.Ambiguous-- },
		func(c *CloudflareChains) { c.Groups = 0; c.Block = 0; c.Resolved = 0 },
		func(c *CloudflareChains) { c.Resolved = 0; c.Unique = 1; c.Groups = 1; c.Block = 1 },
	} {
		c := r
		change(&c)
		if b, err := EncodeCloudflareChains(c); err == nil || b != nil {
			t.Fatal("invalid counters", c)
		}
	}
	for _, raw := range []string{wire + wire, wire[:len(wire)-1], strings.Repeat("x", 513),
		strings.Replace(wire, `"unique_records":512`, `"unique_records":511`, 1),
		strings.Replace(wire, `"index_gap":0,`, "", 1), strings.Replace(wire, "{", `{"index_gap":0,`, 1),
		strings.Replace(wire, "{", `{"rule":"private",`, 1), strings.Replace(wire, "schema", "SCHEMA", 1)} {
		if b, err := DecodeCloudflareChains([]byte(raw)); err == nil || b != (CloudflareChains{}) {
			t.Fatal("invalid encoding returned counts")
		}
	}
}
