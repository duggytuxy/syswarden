//go:build linux

package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"syswarden-cli/pkg/firewall"
	"testing"
	"time"
)

func TestAuditForwardObservation(t *testing.T) {
	const wire = `SYSWARDEN_TOPOLOGY {"schema":"syswarden.enforcement.v1","scope":"nft-input-ingress","captured_unix_ms":1234000,"generation":42,"input":"matched","ingress":"matched"}`
	good := firewall.FirewallStructure{Generation: 42, Input: "matched", Ingress: "matched", Forward: "matched"}
	for _, tc := range []struct {
		name           string
		sample         firewall.FirewallStructure
		err            error
		elapsed, age   time.Duration
		local, forward string
	}{
		{"current", good, nil, 0, 0, "matched", "matched"},
		{"lost forwarding", firewall.FirewallStructure{Generation: 42, Input: "matched", Ingress: "matched", Forward: "missing"}, nil, 0, 0, "matched", "missing"},
		{"wrong order", firewall.FirewallStructure{Generation: 42, Input: "matched", Ingress: "matched", Forward: "mismatch"}, nil, 0, 0, "matched", "mismatch"},
		{"invalid label", firewall.FirewallStructure{Generation: 42, Input: "matched", Ingress: "matched", Forward: "private\nmatched"}, nil, 0, 0, "matched", "unknown"},
		{"lost ingress", firewall.FirewallStructure{Generation: 42, Input: "matched", Ingress: "missing", Forward: "matched"}, nil, 0, 0, "degraded", "matched"},
		{"empty", firewall.FirewallStructure{Generation: 42, Input: "missing", Ingress: "missing", Forward: "missing"}, nil, 0, 0, "unavailable", "missing"},
		{"partial", firewall.FirewallStructure{Generation: 42, Input: "matched", Forward: "matched"}, nil, 0, 0, "unknown", "unknown"},
		{"no generation", firewall.FirewallStructure{Input: "matched", Ingress: "matched", Forward: "matched"}, nil, 0, 0, "unknown", "unknown"},
		{"failure", good, errors.New("private read failure"), 0, 0, "unknown", "unknown"},
		{"timeout", good, nil, topologyTimeout, 0, "unknown", "unknown"},
		{"expired", good, nil, 0, topologyAge, "stale", "stale"},
		{"backward", good, nil, 0, -time.Second, "unknown", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			calls, ticks := 0, 0
			start := time.Unix(1234, 0)
			writeFirewallAudit(t.Context(), &out, func(ctx context.Context) (firewall.FirewallStructure, error) {
				calls++
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("missing acquisition deadline")
				}
				return tc.sample, tc.err
			}, func() time.Time {
				ticks++
				switch ticks {
				case 1:
					return start
				case 2:
					return start.Add(tc.elapsed)
				default:
					return start.Add(tc.elapsed + tc.age)
				}
			})
			got := out.String()
			if calls != 1 || !strings.HasPrefix(got, "NFT STRUCTURE: "+tc.local+" |") ||
				strings.Count(got, "SYSWARDEN_TOPOLOGY ") != 1 || strings.Count(got, "NFT FORWARD ") != 1 ||
				!strings.Contains(got, "\nNFT FORWARD (docker_protect): "+tc.forward+"\n") ||
				!strings.Contains(got, "packet outcomes remain unverified") || strings.Contains(got, "private") {
				t.Fatal("audit mixed or disclosed observations")
			}
			if tc.local == "matched" && !strings.Contains(got, "\n"+wire+"\n") {
				t.Fatal("forwarding changed the portable v1 receipt")
			}
		})
	}
}
