package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"syswarden-cli/pkg/firewall"
)

func TestDeclaredAuditIsLocalAndExpiresWithRead(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	for _, state := range []string{"matched", "mismatch", "untrusted"} {
		probe := func(context.Context) (firewall.FirewallStructure, error) {
			return firewall.FirewallStructure{Generation: 7, Input: "matched", Ingress: "matched", Forward: "matched", Declared: state}, nil
		}
		sample := observeTopology(t.Context(), probe, func() time.Time { return start })
		raw, err := json.Marshal(sample)
		if err != nil || strings.Contains(strings.ToLower(string(raw)), "declared") {
			t.Fatal("portable receipt changed")
		}
		want := state
		if state == "untrusted" {
			want = "unknown"
		}
		for _, tc := range []struct {
			at     time.Time
			status string
		}{
			{start, want}, {start.Add(topologyAge), "stale"}, {start.Add(-time.Millisecond), "unknown"},
		} {
			var out bytes.Buffer
			writeDeclaredAudit(&out, sample, tc.at)
			if !strings.HasPrefix(out.String(), "NFT DECLARED (operator-policy): "+tc.status+"\n") {
				t.Fatal(out.String())
			}
		}
	}
}
