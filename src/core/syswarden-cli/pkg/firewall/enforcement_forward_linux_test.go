//go:build linux

package firewall

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func parseForwardFixture(t *testing.T, wire []byte) (enforcementTopology, error) {
	t.Helper()
	_, entries, err := enforcementEntries(wire)
	if err != nil || len(entries) < 1 {
		t.Fatal("invalid fixture envelope", err)
	}
	return parseEnforcementTopology(nftTableTarget{"inet", "syswarden"}, entries[1:])
}

func TestEnforcementForwardProfiles(t *testing.T) {
	// These are synthetic, independently compiled terse table fixtures.
	kernels := fixtureNFTInetKernel(t)
	for index, source := range fixtureNFTInetSources(t) {
		t.Run(fmt.Sprintf("%s/%02d", source.Profile, index), func(t *testing.T) {
			topo, err := parseForwardFixture(t, kernels[index])
			if err != nil {
				t.Fatal(err)
			}
			want := "matched"
			if source.Profile != "current" {
				// Older profiles lack the two source and TCP port exceptions.
				want = "mismatch"
			}
			if got, _ := topo.forwardStatus(); got != want {
				t.Fatalf("forward status = %s, want %s", got, want)
			}
		})
	}

	// List-only mode changes host input but keeps the complete forward chain.
	full := fixtureNFTCurrentFiles(t)[0].Source
	lists, err := listPolicySource([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	_, chain, found := strings.Cut(full, "\tchain docker_protect {\n")
	body, _, closed := strings.Cut(chain, "\n\t}\n")
	if !found || !closed || !bytes.Contains(lists, []byte("\tchain docker_protect {\n"+body+"\n\t}\n")) {
		t.Fatal("list projection changed the forward chain")
	}
}

func TestEnforcementForwardLayout(t *testing.T) {
	kernels := fixtureNFTInetKernel(t)
	wire := kernels[len(kernels)-1]
	const chain = "docker_protect"
	for _, tc := range []struct {
		name, want string
		change     func(enforcementTopology, []map[string]any)
	}{
		{"absent", "missing", func(p enforcementTopology, _ []map[string]any) {
			delete(p.rules, chain)
			delete(p.chains, chain)
		}},
		{"orphan rules", "unknown", func(p enforcementTopology, _ []map[string]any) { delete(p.chains, chain) }},
		{"empty chain", "mismatch", func(p enforcementTopology, _ []map[string]any) { delete(p.rules, chain) }},
		{"type", "mismatch", func(p enforcementTopology, _ []map[string]any) { p.chains[chain]["type"] = "nat" }},
		{"hook", "mismatch", func(p enforcementTopology, _ []map[string]any) { p.chains[chain]["hook"] = "input" }},
		{"priority", "mismatch", func(p enforcementTopology, _ []map[string]any) { p.chains[chain]["prio"] = json.Number("-9") }},
		{"policy", "mismatch", func(p enforcementTopology, _ []map[string]any) { p.chains[chain]["policy"] = "drop" }},
		{"chain attribute", "mismatch", func(p enforcementTopology, _ []map[string]any) { p.chains[chain]["flags"] = []any{} }},
		{"dynamic flags", "mismatch", func(p enforcementTopology, _ []map[string]any) { p.sets["banned_ips6"]["flags"] = []any{"interval"} }},
		{"static merge", "mismatch", func(p enforcementTopology, _ []map[string]any) { delete(p.sets["syswarden_blacklist"], "auto-merge") }},
		{"allowlist type", "mismatch", func(p enforcementTopology, _ []map[string]any) {
			p.sets["syswarden_whitelist_ports6"]["type"] = "ipv6_addr"
		}},
		{"missing allowance", "unknown", func(p enforcementTopology, _ []map[string]any) { delete(p.sets, "syswarden_whitelist") }},
		{"missing dynamic set", "unknown", func(p enforcementTopology, _ []map[string]any) { delete(p.sets, "banned_ips") }},
		{"missing static set", "unknown", func(p enforcementTopology, _ []map[string]any) { delete(p.sets, "syswarden_blacklist6") }},
		{"missing optional declaration", "unknown", func(p enforcementTopology, _ []map[string]any) { delete(p.sets, "syswarden_geoip") }},
		{"wrong exception", "mismatch", func(_ enforcementTopology, r []map[string]any) {
			r[2]["expr"] = r[0]["expr"]
		}},
		{"earlier verdict", "mismatch", func(_ enforcementTopology, r []map[string]any) {
			r[0]["expr"] = []any{map[string]any{"accept": nil}}
		}},
		{"conditional drop", "mismatch", func(_ enforcementTopology, r []map[string]any) {
			r[7]["expr"] = slices.Insert(r[7]["expr"].([]any), 1, any(map[string]any{"limit": map[string]any{"rate": json.Number("1")}}))
		}},
		{"state before bans", "mismatch", func(_ enforcementTopology, r []map[string]any) { r[4], r[12] = r[12], r[4] }},
		{"wrong state", "mismatch", func(_ enforcementTopology, r []map[string]any) {
			r[12]["expr"].([]any)[0].(map[string]any)["match"].(map[string]any)["right"] = []any{"established", "new"}
		}},
		{"verdict", "mismatch", func(_ enforcementTopology, r []map[string]any) {
			r[10]["expr"].([]any)[2] = map[string]any{"accept": nil}
		}},
		{"rule attribute", "mismatch", func(_ enforcementTopology, r []map[string]any) { r[5]["comment"] = "other" }},
		{"missing counter", "mismatch", func(_ enforcementTopology, r []map[string]any) {
			r[11]["expr"] = slices.Delete(r[11]["expr"].([]any), 1, 2)
		}},
		{"lost strict pair with strict input", "mismatch", func(p enforcementTopology, r []map[string]any) { p.rules[chain] = r[:17] }},
		{"optional order", "mismatch", func(_ enforcementTopology, r []map[string]any) { r[13], r[15] = r[15], r[13] }},
		{"optional pair removed", "mismatch", func(p enforcementTopology, r []map[string]any) { p.rules[chain] = slices.Delete(r, 13, 15) }},
		{"extra trailing rule", "mismatch", func(p enforcementTopology, r []map[string]any) { p.rules[chain] = append(r, r[4]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			topo, err := parseForwardFixture(t, wire)
			if err != nil || len(topo.rules[chain]) != 19 {
				t.Fatal("invalid complete forward fixture", err)
			}
			tc.change(topo, topo.rules[chain])
			if got, _ := topo.forwardStatus(); got != tc.want {
				t.Fatalf("forward status = %s, want %s", got, tc.want)
			}
		})
	}
	// Exercise every family, direction and ban set without reducing rule count.
	for i := 4; i < 12; i++ {
		topo, err := parseForwardFixture(t, wire)
		if err != nil {
			t.Fatal(err)
		}
		rules := topo.rules[chain]
		rules[i]["expr"] = rules[i^1]["expr"]
		if got, _ := topo.forwardStatus(); got != "mismatch" {
			t.Fatalf("duplicate direction at rule %d returned %s", i, got)
		}
	}
}

func TestEnforcementForwardScopedStrictAllow(t *testing.T) {
	kernels := fixtureNFTInetKernel(t)
	wire := kernels[len(kernels)-1]
	pair := map[string]any{"set": []any{"sw0", "sw1"}}
	duplicate := map[string]any{"set": []any{"sw0", "sw0"}}
	large := make([]any, 33)
	for i := range large {
		large[i] = fmt.Sprintf("sw%d", i)
	}
	oversized := map[string]any{"set": large}
	for _, tc := range []struct {
		name, key, want string
		v4, v6          any
	}{
		{"single", "iifname", "matched", "sw0", "sw0"},
		{"multiple", "iifname", "matched", pair, pair},
		{"reordered", "iifname", "matched", pair, map[string]any{"set": []any{"sw1", "sw0"}}},
		{"substitution", "iifname", "mismatch", pair, map[string]any{"set": []any{"sw1", "sw2"}}},
		{"extra field", "iifname", "mismatch", pair, map[string]any{"set": []any{"sw1", "sw0"}, "other": true}},
		{"second duplicate", "iifname", "mismatch", pair, duplicate},
		{"unscoped IPv4", "iifname", "mismatch", nil, pair},
		{"unscoped IPv6", "iifname", "mismatch", pair, nil},
		{"different bindings", "iifname", "mismatch", "sw0", "sw1"},
		{"egress", "oifname", "mismatch", "sw0", "sw0"},
		{"malformed", "iifname", "mismatch", "bad/name", "bad/name"},
		{"duplicate", "iifname", "mismatch", duplicate, duplicate},
		{"too many", "iifname", "mismatch", oversized, oversized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			topo, err := parseForwardFixture(t, wire)
			if err != nil {
				t.Fatal(err)
			}
			rules := topo.rules["docker_protect"]
			for i, right := range []any{tc.v4, tc.v6} {
				if right == nil {
					continue
				}
				rule := rules[len(rules)-2+i]
				selector := map[string]any{"match": map[string]any{
					"op": "==", "left": map[string]any{"meta": map[string]any{"key": tc.key}}, "right": right,
				}}
				rule["expr"] = append([]any{selector}, rule["expr"].([]any)...)
			}
			if got, _ := topo.forwardStatus(); got != tc.want {
				t.Fatalf("forward status = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestEnforcementForwardIngressAgreement(t *testing.T) {
	kernels := fixtureNFTInetKernel(t)
	wire := kernels[len(kernels)-1]
	pair := map[string]any{"set": []any{"sw0", "sw1"}}
	for _, tc := range []struct {
		name        string
		selector    any
		dev         string
		wantForward string
	}{
		{"unscoped", nil, `"sw0"`, "matched"},
		{"single", "sw0", `"sw0"`, "matched"},
		{"both families rebound", "sw1", `"sw0"`, "mismatch"},
		{"same set in another order", pair, `["sw1","sw0"]`, "matched"},
		{"missing interface", "sw0", `["sw0","sw1"]`, "mismatch"},
		{"extra interface", pair, `"sw0"`, "mismatch"},
		{"different set", pair, `["sw0","sw2"]`, "mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEnforcementFixture(t)
			var doc mutableNFTVerificationDocument
			if err := json.Unmarshal(wire, &doc); err != nil {
				t.Fatal(err)
			}
			doc.NFTables[1]["table"].(map[string]any)["handle"] = 2
			if tc.selector != nil {
				for _, ordinal := range []int{17, 18} {
					right := tc.selector
					if _, multiple := right.(map[string]any); multiple && ordinal == 18 {
						right = map[string]any{"set": []any{"sw1", "sw0"}}
					}
					selector := map[string]any{"match": map[string]any{
						"op": "==", "left": map[string]any{"meta": map[string]any{"key": "iifname"}}, "right": right,
					}}
					rule := nftRuleAt(t, doc, "docker_protect", ordinal)
					rule["expr"] = append([]any{selector}, rule["expr"].([]any)...)
				}
			}
			f.output[enforcementInput] = string(marshalMutableNFTVerificationFixture(t, doc))
			f.output[enforcementIngress] = strings.Replace(f.output[enforcementIngress], `"sw0"`, tc.dev, 1)
			if got := f.check(t.Context(), 7, "matched", "matched"); got.Forward != tc.wantForward ||
				!slices.Equal(f.commands, []string{enforcementList, enforcementInput, enforcementIngress}) {
				t.Fatal("wrong cross-table result or additional command", got, f.commands)
			}
			// A standalone forward chain can still match its own layout.
			f.output[enforcementList] = enforcementDocument(enforcementInputID)
			if got := f.check(t.Context(), 7, "matched", "missing"); got.Forward != "matched" {
				t.Fatal("missing ingress changed the independent forward result", got)
			}
			f.after.Generation++
			f.check(t.Context(), 0, "unknown", "unknown")
		})
	}
}

func TestEnforcementForwardCounterRead(t *testing.T) {
	kernels := fixtureNFTInetKernel(t)
	wire := kernels[len(kernels)-1]
	for _, tc := range []struct {
		name    string
		counter any
		valid   bool
	}{
		{"progress", map[string]any{"packets": 7, "bytes": json.Number("18446744073709551615")}, true},
		{"overflow", map[string]any{"packets": 7, "bytes": json.Number("18446744073709551616")}, false},
		{"negative", map[string]any{"packets": -1, "bytes": 0}, false},
		{"text", map[string]any{"packets": "7", "bytes": 0}, false},
		{"incomplete", map[string]any{"packets": 7}, false},
		{"named", "external", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc mutableNFTVerificationDocument
			if err := json.Unmarshal(wire, &doc); err != nil {
				t.Fatal(err)
			}
			expr := nftRuleExpressionsAt(t, doc, "docker_protect", 5)
			expr[1] = map[string]any{"counter": tc.counter}
			topo, err := parseForwardFixture(t, marshalMutableNFTVerificationFixture(t, doc))
			if tc.valid {
				if got, _ := topo.forwardStatus(); err != nil || got != "matched" {
					t.Fatal("valid counter progress rejected", err)
				}
			} else if err != errEnforcementUnavailable {
				t.Fatal("malformed counter did not invalidate the observation", err)
			}
		})
	}
}
