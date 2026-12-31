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

// The same generated set declarations apply to local and forwarded paths.
// The topology parser already checked the name, table, family and handle.
func matchesEnforcementSet(set map[string]any, name, suffix string) bool {
	kind := "ipv4_addr"
	if suffix == "6" {
		kind = "ipv6_addr"
	}
	switch name {
	case "banned_ips":
		return len(set) == 6 && set["type"] == kind && reflect.DeepEqual(set["flags"], []any{"interval", "timeout"})
	case "syswarden_whitelist_ports":
		return len(set) == 6 && reflect.DeepEqual(set["type"], []any{kind, "inet_service"}) && reflect.DeepEqual(set["flags"], []any{"interval"})
	default:
		return len(set) == 7 && set["type"] == kind && set["auto-merge"] == true && reflect.DeepEqual(set["flags"], []any{"interval"})
	}
}

func (topo enforcementTopology) matches(family, chain string, raw []byte) (bool, error) {
	for _, suffix := range []string{"", "6"} {
		if !matchesEnforcementSet(topo.sets["banned_ips"+suffix], "banned_ips", suffix) {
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
	match := func(left, right any) any {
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
	// Older profiles can omit an entire source set pair. A reference
	// without its declaration is an incomplete read.
	takePair := func(name string, actions ...any) (bool, error) {
		references := 0
		for _, f := range families {
			left := payload(f.protocol, "saddr")
			if name == "syswarden_whitelist_ports" {
				left = map[string]any{"concat": []any{left, payload("tcp", "dport")}}
			}
			set := topo.sets[name+f.suffix]
			expr := append([]any{match(left, "@"+name+f.suffix)}, actions...)
			if !take(expr...) {
				if set != nil {
					return false, nil
				}
				continue
			}
			if set == nil {
				return false, errEnforcementUnavailable
			}
			if !matchesEnforcementSet(set, name, f.suffix) {
				return false, nil
			}
			references++
		}
		return references == 0 || references == len(families), nil
	}
	for _, name := range []string{"syswarden_whitelist", "syswarden_whitelist_ports"} {
		if ok, err := takePair(name, accept); !ok {
			return false, err
		}
	}
	logged := 0
	limit := map[string]any{"limit": map[string]any{"rate": json.Number("2"), "burst": json.Number("5"), "per": "second"}}
	counter := map[string]any{"counter": map[string]any{"packets": json.Number("0"), "bytes": json.Number("0")}}
	for _, f := range families {
		banned := match(payload(f.protocol, "saddr"), "@banned_ips"+f.suffix)
		if input {
			if !take(banned, counter, drop) {
				return false, nil
			}
		} else {
			log := map[string]any{"log": map[string]any{"prefix": "[SYSWARDEN-WAF-BLOCK] "}}
			if take(banned, limit, log) {
				logged++
			}
			if !take(banned, drop) {
				return false, nil
			}
		}
	}
	// Recognize both paired ingress logging and layouts without logs.
	// A single remaining log rule is inconsistent with either profile.
	if logged != 0 && logged != len(families) {
		return false, nil
	}
	const name = "syswarden_blacklist"
	repeated := map[string]bool{"@banned_ips": true, "@" + name: true}
	if input {
		// In both full and list-only profiles, the persistent source
		// drops immediately follow the dynamic drops. Older dynamic-only
		// layouts have neither these declarations nor their references.
		if ok, err := takePair(name, counter, drop); !ok {
			return false, err
		}
	} else if topo.sets[name] != nil || topo.sets[name+"6"] != nil {
		// Ingress places four TCP checks between the two block groups.
		// Check the intervening rules in order instead of searching ahead
		// for a drop past an unknown verdict.
		tcp := match(payload("ip", "protocol"), "tcp")
		flags := payload("tcp", "flags")
		all := []any{"fin", "syn", "rst", "psh", "ack", "urg"}
		absent := map[string]any{"match": map[string]any{"op": "!", "left": flags, "right": all}}
		if !take(tcp, absent, counter, drop) {
			return false, nil
		}
		for _, bits := range [][]any{all, {"fin", "syn"}, {"syn", "rst"}} {
			mask := map[string]any{"|": bits}
			if !take(tcp, match(map[string]any{"&": []any{flags, mask}}, mask), counter, drop) {
				return false, nil
			}
		}
		log := map[string]any{"log": map[string]any{"prefix": "[SYSWARDEN-BLOCK] "}}
		for _, f := range families {
			source := match(payload(f.protocol, "saddr"), "@"+name+f.suffix)
			if !take(source, limit, log) || !take(source, drop) {
				return false, nil
			}
			set := topo.sets[name+f.suffix]
			if set == nil {
				return false, errEnforcementUnavailable
			}
			if !matchesEnforcementSet(set, name, f.suffix) {
				return false, nil
			}
		}
	}
	for _, rule := range rules {
		if legacyFail2banNFTContains(rule["expr"], repeated) {
			if !input && topo.sets[name] == nil && legacyFail2banNFTContains(rule["expr"], map[string]bool{"@" + name: true}) {
				return false, errEnforcementUnavailable
			}
			return false, nil
		}
	}
	return true, nil
}
