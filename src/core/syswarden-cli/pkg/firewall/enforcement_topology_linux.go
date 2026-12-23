//go:build linux

package firewall

import (
	"encoding/json"
	"reflect"
	"syscall"
)

type enforcementTopology struct {
	sets, chains map[string]map[string]any
	rules        map[string][]map[string]any
}

func parseEnforcementTopology(target nftTableTarget, entries []any) (enforcementTopology, error) {
	topo := enforcementTopology{
		sets:   make(map[string]map[string]any),
		chains: make(map[string]map[string]any),
		rules:  make(map[string][]map[string]any),
	}
	seen := make(map[json.Number]bool)
	for _, entry := range entries {
		wrapper, _ := entry.(map[string]any)
		if len(wrapper) != 1 {
			return topo, errEnforcementUnavailable
		}
		for kind, raw := range wrapper {
			obj, _ := raw.(map[string]any)
			handle, _ := obj["handle"].(json.Number)
			if obj["family"] != target.family || obj["table"] != target.name || !legacyFail2banNFTHandle(obj) || seen[handle] {
				return topo, errEnforcementUnavailable
			}
			seen[handle] = true
			switch kind {
			case "chain", "set":
				name, _ := obj["name"].(string)
				declarations := topo.chains
				if kind == "set" {
					if _, populated := obj["elem"]; populated {
						return topo, errEnforcementUnavailable
					}
					declarations = topo.sets
				}
				if name == "" || len(name) > 255 || declarations[name] != nil {
					return topo, errEnforcementUnavailable
				}
				declarations[name] = obj
			case "rule":
				chain, _ := obj["chain"].(string)
				if chain == "" || len(chain) > 255 || normalizeNFTInetCounters(obj) != nil {
					return topo, errEnforcementUnavailable
				}
				topo.rules[chain] = append(topo.rules[chain], obj)
			default:
				return topo, errEnforcementUnavailable
			}
		}
	}
	for chain := range topo.rules {
		if topo.chains[chain] == nil {
			return topo, errEnforcementUnavailable
		}
	}
	return topo, nil
}

func (topo enforcementTopology) matches(family, chain string, raw []byte) (bool, error) {
	for name, kind := range map[string]string{"banned_ips": "ipv4_addr", "banned_ips6": "ipv6_addr"} {
		set := topo.sets[name]
		if len(set) != 6 || set["type"] != kind || !reflect.DeepEqual(set["flags"], []any{"interval", "timeout"}) {
			return false, nil
		}
	}
	base := topo.chains[chain]
	if base["type"] != "filter" {
		return false, nil
	}
	if family == "inet" {
		// List-only mode accepts unmatched input. Full mode drops it.
		if len(base) != 8 || base["hook"] != "input" || base["prio"] != json.Number("-10") ||
			base["policy"] != "drop" && base["policy"] != "accept" {
			return false, nil
		}
	} else if len(base) != 9 || base["hook"] != "ingress" || base["prio"] != json.Number("-500") ||
		base["policy"] != "accept" || enforcementDevices(base["dev"]) == nil {
		return false, nil
	}

	rules := topo.rules[chain]
	// A dispatch ahead of the bans is safe to recognize only with its exact
	// control-plane rules. Older layouts without that extension omit the jump.
	if topo.chains[ipv6ControlPlaneChain] != nil {
		doc, err := decodeNFTJSON(raw)
		if err != nil || len(rules) == 0 || verifyIPv6ControlPlane(doc, family) != nil {
			return false, nil
		}
		rules = rules[1:]
	}
	return topo.matchRules(rules, family == "inet")
}

func enforcementDevices(raw any) map[string]bool {
	devices, list := raw.([]any)
	if !list {
		devices = []any{raw}
	} else if len(devices) < 2 || len(devices) > 32 {
		return nil
	}
	seen := make(map[string]bool)
	for _, device := range devices {
		name, _ := device.(string)
		if _, err := canonicalInterfaceName(name); err != nil || len(name) >= syscall.IFNAMSIZ || seen[name] {
			return nil
		}
		seen[name] = true
	}
	return seen
}

// Recognize only the generated exceptions before the two drops. An arbitrary
// earlier verdict, a conditional drop or an extra operand cannot serve as proof.
func (topo enforcementTopology) matchRules(rules []map[string]any, input bool) (bool, error) {
	take := func(expr ...any) bool {
		if len(rules) == 0 || len(rules[0]) != 5 || !reflect.DeepEqual(rules[0]["expr"], expr) {
			return false
		}
		rules = rules[1:]
		return true
	}
	match := func(left any, right string) any {
		return map[string]any{"match": map[string]any{"op": "==", "left": left, "right": right}}
	}
	payload := func(protocol, field string) any {
		return map[string]any{"payload": map[string]any{"protocol": protocol, "field": field}}
	}
	accept := map[string]any{"accept": nil}
	drop := map[string]any{"drop": nil}
	families := []struct{ protocol, suffix string }{{"ip", ""}, {"ip6", "6"}}
	if input {
		take(match(map[string]any{"meta": map[string]any{"key": "iifname"}}, "lo"), accept)
	}
	// A referenced allowlist without a declaration is an incomplete read.
	for _, f := range families {
		name := "syswarden_whitelist" + f.suffix
		if take(match(payload(f.protocol, "saddr"), "@"+name), accept) && topo.sets[name] == nil {
			return false, errEnforcementUnavailable
		}
	}
	for _, f := range families {
		name := "syswarden_whitelist_ports" + f.suffix
		pair := []any{payload(f.protocol, "saddr"), payload("tcp", "dport")}
		if take(match(map[string]any{"concat": pair}, "@"+name), accept) && topo.sets[name] == nil {
			return false, errEnforcementUnavailable
		}
	}
	for _, f := range families {
		banned := match(payload(f.protocol, "saddr"), "@banned_ips"+f.suffix)
		if input {
			counter := map[string]any{"counter": map[string]any{"packets": json.Number("0"), "bytes": json.Number("0")}}
			if !take(banned, counter, drop) {
				return false, nil
			}
		} else {
			limit := map[string]any{"limit": map[string]any{"rate": json.Number("2"), "burst": json.Number("5"), "per": "second"}}
			log := map[string]any{"log": map[string]any{"prefix": "[SYSWARDEN-WAF-BLOCK] "}}
			take(banned, limit, log)
			if !take(banned, drop) {
				return false, nil
			}
		}
	}
	for _, rule := range rules {
		if legacyFail2banNFTContains(rule["expr"], map[string]bool{"@banned_ips": true}) {
			return false, nil
		}
	}
	return true, nil
}
