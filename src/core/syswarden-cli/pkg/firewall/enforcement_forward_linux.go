//go:build linux

package firewall

import (
	"encoding/json"
	"reflect"
)

// forwardStatus inspects only the normalized inet table from this observation.
// Both policy modes use the same forward chain. A match says nothing about
// routing, published services, set contents or the fate of a packet.
func (topo enforcementTopology) forwardStatus() (string, map[string]bool) {
	if topo.chains == nil || topo.sets == nil || topo.rules == nil {
		return enforcementUnknown, nil
	}
	const chain = "docker_protect"
	base := topo.chains[chain]
	rules := topo.rules[chain]
	if base == nil {
		if len(rules) != 0 {
			return enforcementUnknown, nil
		}
		return "missing", nil
	}
	if len(base) != 8 || base["family"] != "inet" || base["table"] != "syswarden" ||
		base["type"] != "filter" || base["hook"] != "forward" || base["prio"] != json.Number("-10") || base["policy"] != "accept" {
		return "mismatch", nil
	}

	// Four exceptions, eight drops and one state rule, then at most three
	// dual-stack pairs. Reject extra verdicts even after the last known rule.
	if len(rules) < 13 || len(rules) > 19 || len(rules)%2 == 0 {
		return "mismatch", nil
	}
	take := func(expr ...any) bool {
		if len(rules) == 0 || len(rules[0]) != 5 || !reflect.DeepEqual(rules[0]["expr"], expr) {
			return false
		}
		rules = rules[1:]
		return true
	}
	payload := func(protocol, field string) any {
		return map[string]any{"payload": map[string]any{"protocol": protocol, "field": field}}
	}
	match := func(op string, left, right any) any {
		return map[string]any{"match": map[string]any{"op": op, "left": left, "right": right}}
	}
	accept := map[string]any{"accept": nil}
	drop := map[string]any{"drop": nil}
	// parseEnforcementTopology validates both uint64 fields before zeroing them.
	counter := map[string]any{"counter": map[string]any{"packets": json.Number("0"), "bytes": json.Number("0")}}
	families := []struct{ protocol, suffix string }{{"ip", ""}, {"ip6", "6"}}
	for _, f := range families {
		if !take(match("==", payload(f.protocol, "saddr"), "@syswarden_whitelist"+f.suffix), accept) {
			return "mismatch", nil
		}
	}
	for _, f := range families {
		pair := []any{payload(f.protocol, "saddr"), payload("tcp", "dport")}
		if !take(match("==", map[string]any{"concat": pair}, "@syswarden_whitelist_ports"+f.suffix), accept) {
			return "mismatch", nil
		}
	}
	for _, name := range []string{"banned_ips", "syswarden_blacklist"} {
		for _, f := range families {
			for _, field := range []string{"saddr", "daddr"} {
				if !take(match("==", payload(f.protocol, field), "@"+name+f.suffix), counter, drop) {
					return "mismatch", nil
				}
			}
		}
	}
	state := map[string]any{"ct": map[string]any{"key": "state"}}
	if !take(match("in", state, []any{"established", "related"}), accept) {
		return "mismatch", nil
	}

	required := []string{"syswarden_whitelist", "syswarden_whitelist_ports", "banned_ips", "syswarden_blacklist"}
	for _, name := range []string{"syswarden_geoip", "syswarden_asn"} {
		if !take(match("==", payload("ip", "saddr"), "@"+name), counter, drop) {
			if topo.sets[name] != nil || topo.sets[name+"6"] != nil {
				return "mismatch", nil
			}
			continue
		}
		if !take(match("==", payload("ip6", "saddr"), "@"+name+"6"), counter, drop) {
			return "mismatch", nil
		}
		required = append(required, name)
	}
	var scope map[string]bool
	if len(rules) != 0 {
		// Strict allow may apply to all interfaces or to one identical
		// protected ingress selection in both address families.
		selector, devices := forwardIngressSelector(rules[0])
		scope = devices
		for _, f := range families {
			expr := []any{match("!=", payload(f.protocol, "saddr"), "@syswarden_zt_allowed"+f.suffix), counter, drop}
			if selector != nil {
				expr = append([]any{selector}, expr...)
			}
			if !take(expr...) {
				return "mismatch", nil
			}
		}
		required = append(required, "syswarden_zt_allowed")
	} else if topo.inputUsesStrictAllow() {
		// Both modes declare the sets. A remaining input reference proves
		// that the pair cannot simply be treated as an optional absent tail.
		return "mismatch", nil
	}
	if len(rules) != 0 {
		return "mismatch", nil
	}
	return topo.forwardSetStatus(required), scope
}

func (topo enforcementTopology) inputUsesStrictAllow() bool {
	for _, rule := range topo.rules["stateful_protect"] {
		expr, _ := rule["expr"].([]any)
		for _, item := range expr {
			wrapper, _ := item.(map[string]any)
			match, _ := wrapper["match"].(map[string]any)
			if match["right"] == "@syswarden_zt_allowed" || match["right"] == "@syswarden_zt_allowed6" {
				return true
			}
		}
	}
	return false
}

// Recover only the selector operand. The caller compares both complete rules,
// including the operator, direction and any additional fields.
func forwardIngressSelector(rule map[string]any) (any, map[string]bool) {
	expr, _ := rule["expr"].([]any)
	if len(expr) != 4 {
		return nil, nil
	}
	first, _ := expr[0].(map[string]any)
	match, _ := first["match"].(map[string]any)
	right := match["right"]
	rawDevices := right
	if value, ok := right.(map[string]any); ok {
		devices, ok := value["set"].([]any)
		if !ok || len(value) != 1 {
			return nil, nil
		}
		rawDevices = devices
	} else if _, single := right.(string); !single {
		return nil, nil
	}
	scope := enforcementDevices(rawDevices)
	if scope == nil {
		return nil, nil
	}
	return map[string]any{"match": map[string]any{
		"op": "==", "left": map[string]any{"meta": map[string]any{"key": "iifname"}}, "right": right,
	}}, scope
}

func (topo enforcementTopology) forwardSetStatus(required []string) string {
	for _, name := range required {
		for _, f := range []struct{ suffix, kind string }{{"", "ipv4_addr"}, {"6", "ipv6_addr"}} {
			set := topo.sets[name+f.suffix]
			if set == nil {
				// A reference without its declaration is an incomplete read.
				return enforcementUnknown
			}
			switch name {
			case "banned_ips":
				if len(set) != 6 || set["type"] != f.kind || !reflect.DeepEqual(set["flags"], []any{"interval", "timeout"}) {
					return "mismatch"
				}
			case "syswarden_whitelist_ports":
				if len(set) != 6 || !reflect.DeepEqual(set["type"], []any{f.kind, "inet_service"}) || !reflect.DeepEqual(set["flags"], []any{"interval"}) {
					return "mismatch"
				}
			default:
				if len(set) != 7 || set["type"] != f.kind || set["auto-merge"] != true || !reflect.DeepEqual(set["flags"], []any{"interval"}) {
					return "mismatch"
				}
			}
		}
	}
	return "matched"
}
