//go:build linux

package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// nft 1.0.9 omits auto-merge and ingress device bindings from JSON.
// Its terse text reports both and includes the table, set and chain handles.
// Runtime retirement repeats this read under its existing generation fence.
func observeNFTRemovalTable(ctx context.Context, runner nftCommandRunner, target nftTableTarget) ([]byte, nftRuntimeCapture, error) {
	start := time.Now().UTC()
	wire, err := runner.Run(ctx, nil, "-j", "list", "table", target.family, target.name)
	window := nftRuntimeCapture{start, time.Now().UTC()}
	if err != nil || target.family == "arp" {
		return wire, window, err
	}
	bound, err := bindNFT109Table(wire, target, func() ([]byte, error) {
		return runner.Run(ctx, nil, "-ta", "list", "table", target.family, target.name)
	})
	return bound, window, err
}

func bindNFT109Table(wire []byte, target nftTableTarget, readText func() ([]byte, error)) ([]byte, error) {
	document, err := decodeLegacyFail2banNFTJSON(wire)
	if err != nil {
		return nil, err
	}
	entries, _ := document["nftables"].([]any)
	if len(entries) < 2 {
		return wire, nil
	}
	first, _ := entries[0].(map[string]any)
	meta, _ := first["metainfo"].(map[string]any)
	if meta["version"] != "1.0.9" {
		return wire, nil
	}
	second, _ := entries[1].(map[string]any)
	table, _ := second["table"].(map[string]any)
	if len(entries) > 192 || len(second) != 1 || table["family"] != target.family || table["name"] != target.name || !legacyFail2banNFTHandle(table) {
		return nil, fmt.Errorf("unbound nft 1.0.9 table identity")
	}
	text, err := readText()
	if err != nil {
		return nil, err
	}
	tokens, err := scanNFTPersistence(text)
	if err != nil {
		return nil, err
	}
	for _, token := range tokens {
		if token.kind == 'q' && bytes.IndexByte(text[token.start:token.end], '\n') >= 0 {
			return nil, fmt.Errorf("multiline quoted nft 1.0.9 declaration")
		}
	}
	header := fmt.Sprintf("table %s %s { # handle %s\n", target.family, target.name, table["handle"])
	remainder, ok := strings.CutPrefix(string(text), header)
	if !ok {
		return nil, fmt.Errorf("nft 1.0.9 table handle differs between observations")
	}
	rulesByChain := make(map[string]string)
	for _, entry := range entries[2:] {
		wrapper, _ := entry.(map[string]any)
		switch {
		case wrapper["set"] != nil:
			set, _ := wrapper["set"].(map[string]any)
			remainder, err = bindNFT109Set(remainder, set)
		case wrapper["chain"] != nil:
			chain, _ := wrapper["chain"].(map[string]any)
			name, _ := chain["name"].(string)
			remainder, rulesByChain[name], err = bindNFT109Chain(remainder, chain)
		case wrapper["rule"] != nil:
			rule, _ := wrapper["rule"].(map[string]any)
			chain, _ := rule["chain"].(string)
			line, rest, ok := strings.Cut(rulesByChain[chain], "\n")
			if !ok || !legacyFail2banNFTHandle(rule) || !strings.HasPrefix(line, "\t\t") || !strings.HasSuffix(line, " # handle "+fmt.Sprint(rule["handle"])) {
				return nil, fmt.Errorf("nft 1.0.9 rule handle or order differs between observations")
			}
			rulesByChain[chain] = rest
			bindNFT109TCPFlags(rule)
		}
		if err != nil {
			return nil, err
		}
	}
	for _, rest := range rulesByChain {
		if rest != "" {
			return nil, fmt.Errorf("unmatched nft 1.0.9 chain fields or rules")
		}
	}
	if remainder != "}\n" {
		return nil, fmt.Errorf("unmatched nft 1.0.9 table declarations")
	}
	return json.Marshal(document)
}

// Consume entire declarations from the start of the printer output, in
// order. Extra lines, comments, mismatched handles and unknown types refuse
// corroboration. Populations remain intact in the original full JSON.
func bindNFT109Set(text string, set map[string]any) (string, error) {
	name, _ := set["name"].(string)
	if !nftSetNameRE.MatchString(name) || !legacyFail2banNFTHandle(set) {
		return "", fmt.Errorf("invalid nft 1.0.9 set identity")
	}
	asWords := func(value any, separator string) string {
		if word, ok := value.(string); ok && nftSetNameRE.MatchString(word) {
			return word
		}
		parts, ok := value.([]any)
		if !ok || len(parts) == 0 || len(parts) > 4 {
			return ""
		}
		words := make([]string, len(parts))
		for i, part := range parts {
			word, ok := part.(string)
			if !ok || !nftSetNameRE.MatchString(word) {
				return ""
			}
			words[i] = word
		}
		return strings.Join(words, separator)
	}
	typ, flags := asWords(set["type"], " . "), asWords(set["flags"], ",")
	header := fmt.Sprintf("\tset %s { # handle %s\n\t\ttype %s\n\t\tflags %s\n", name, set["handle"], typ, flags)
	body, ok := strings.CutPrefix(text, header)
	if !ok || typ == "" || flags == "" {
		return "", fmt.Errorf("nft 1.0.9 set declaration differs between observations")
	}
	body, merged := strings.CutPrefix(body, "\t\tauto-merge\n")
	if _, present := set["auto-merge"]; present {
		return "", fmt.Errorf("unexpected nft 1.0.9 JSON auto-merge field")
	}
	if merged {
		set["auto-merge"] = true
	}
	rest, ok := strings.CutPrefix(body, "\t}\n\n")
	if !ok {
		return "", fmt.Errorf("unrecognized nft 1.0.9 set declaration")
	}
	return rest, nil
}

func bindNFT109Chain(text string, chain map[string]any) (string, string, error) {
	name, _ := chain["name"].(string)
	if name == "" || strings.ContainsAny(name, " \t\n\r{}#\"") || !legacyFail2banNFTHandle(chain) {
		return "", "", fmt.Errorf("unbound nft 1.0.9 chain")
	}
	header := fmt.Sprintf("\tchain %s { # handle %s\n", name, chain["handle"])
	body, ok := strings.CutPrefix(text, header)
	if !ok {
		return "", "", fmt.Errorf("nft 1.0.9 chain handle differs between observations")
	}
	rules, rest, ok := strings.Cut(body, "\t}\n")
	if !ok {
		return "", "", fmt.Errorf("incomplete nft 1.0.9 chain")
	}
	rest = strings.TrimPrefix(rest, "\n")
	if _, hooked := chain["hook"]; !hooked {
		return rest, rules, nil
	}
	line, rules, ok := strings.Cut(rules, "\n")
	if !ok {
		return "", "", fmt.Errorf("missing nft 1.0.9 hook declaration")
	}
	if name == "ingress_frontline" {
		if err := bindNFT109IngressDevices(line, chain); err != nil {
			return "", "", err
		}
	} else {
		prio, _ := chain["prio"].(json.Number)
		priority := map[json.Number]string{"-10": "filter - 10", "0": "filter"}[prio]
		expected := fmt.Sprintf("\t\ttype %s hook %s priority %s; policy %s;", chain["type"], chain["hook"], priority, chain["policy"])
		if priority == "" || line != expected {
			return "", "", fmt.Errorf("nft 1.0.9 chain declaration differs between observations")
		}
	}
	return rest, rules, nil
}

func bindNFT109IngressDevices(line string, chain map[string]any) error {
	hook, end := strings.CutSuffix(line, " priority -500; policy accept;")
	if !end {
		return fmt.Errorf("unrecognized nft 1.0.9 ingress hook")
	}
	var binding any
	if name, ok := strings.CutPrefix(hook, "\t\ttype filter hook ingress device \""); ok {
		name, closed := strings.CutSuffix(name, "\"")
		if !closed {
			return fmt.Errorf("unrecognized nft 1.0.9 single ingress device")
		}
		if _, err := canonicalInterfaceName(name); err != nil {
			return err
		}
		binding = name
	} else {
		devices, ok := strings.CutPrefix(hook, "\t\ttype filter hook ingress devices = { ")
		devices, end := strings.CutSuffix(devices, " }")
		names := strings.Split(devices, ", ")
		if !ok || !end || len(names) < 2 || len(names) > 32 {
			return fmt.Errorf("unrecognized nft 1.0.9 ingress device binding")
		}
		for _, name := range names {
			if _, err := canonicalInterfaceName(name); err != nil {
				return err
			}
		}
		binding = names
	}
	if _, present := chain["dev"]; present {
		return fmt.Errorf("unexpected nft 1.0.9 JSON ingress device")
	}
	chain["dev"] = binding
	return nil
}

// The older printer encodes a TCP flag union as a list inside its bitwise
// match. The complete rule comparator still checks each flag, operand,
// operator, verdict and the position of the rule.
func bindNFT109TCPFlags(rule map[string]any) {
	expressions, _ := rule["expr"].([]any)
	for _, raw := range expressions {
		expression, _ := raw.(map[string]any)
		match, _ := expression["match"].(map[string]any)
		left, _ := match["left"].(map[string]any)
		args, _ := left["&"].([]any)
		if len(args) != 2 || !reflect.DeepEqual(args[0], map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "flags"}}) {
			continue
		}
		if flags, ok := args[1].([]any); ok {
			args[1] = map[string]any{"|": flags}
			if values, ok := match["right"].([]any); ok {
				match["right"] = map[string]any{"|": values}
			}
		}
	}
}
