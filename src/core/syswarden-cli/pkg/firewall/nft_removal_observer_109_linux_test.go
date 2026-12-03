//go:build linux

package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestNFT109RetirementRequiresIndependentDeclarations(t *testing.T) {
	target := nftTableTarget{"netdev", "syswarden_hw_drop"}
	const wire = `{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"netdev","name":"syswarden_hw_drop","handle":12}},{"set":{"family":"netdev","table":"syswarden_hw_drop","type":"ipv4_addr","name":"syswarden_whitelist","flags":["interval"],"handle":3,"elem":["192.0.2.18"]}},{"chain":{"family":"netdev","table":"syswarden_hw_drop","name":"ingress_frontline","handle":8,"type":"filter","hook":"ingress","prio":-500,"policy":"accept"}}]}`
	const printed = "table netdev syswarden_hw_drop { # handle 12\n" +
		"\tset syswarden_whitelist { # handle 3\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t}\n\n" +
		"\tchain ingress_frontline { # handle 8\n\t\ttype filter hook ingress devices = { test0, test1 } priority -500; policy accept;\n\t}\n}\n"
	for _, test := range []struct {
		name, find, replacement string
		accepted, merged        bool
	}{
		{"complete", "", "", true, true},
		{"without auto-merge", "\t\tauto-merge\n", "", true, false},
		{"different table", "table netdev", "table inet", false, false},
		{"stale table handle", "handle 12", "handle 11", false, false},
		{"stale set handle", "handle 3", "handle 4", false, false},
		{"stale chain handle", "handle 8", "handle 9", false, false},
		{"different set type", "type ipv4_addr", "type ipv6_addr", false, false},
		{"additional set property", "\t\tauto-merge", "\t\tcomment \"admin\"\n\t\tauto-merge", false, false},
		{"extra chain property", "policy accept;\n", "policy accept;\n\t\tflags offload\n", false, false},
		{"extra rule handle", "policy accept;\n", "policy accept;\n\t\tcounter # handle 20\n", false, false},
		{"different ingress hook", "hook ingress", "hook input", false, false},
		{"changed ingress priority", "priority -500", "priority -501", false, false},
		{"multiline quoted field", "test1", "\"test1\nrule\"", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte(wire)
			text := []byte(strings.Replace(printed, test.find, test.replacement, 1))
			before := bytes.Clone(text)
			bound, err := bindNFT109Table(raw, target, func() ([]byte, error) { return text, nil })
			if !bytes.Equal(raw, []byte(wire)) || !bytes.Equal(before, text) {
				t.Fatal("corroboration modified its original observations")
			}
			if !test.accepted {
				if err == nil {
					t.Fatal("an uncorroborated declaration was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			doc, err := decodeLegacyFail2banNFTJSON(bound)
			if err != nil {
				t.Fatal(err)
			}
			entries := doc["nftables"].([]any)
			set := entries[2].(map[string]any)["set"].(map[string]any)
			chain := entries[3].(map[string]any)["chain"].(map[string]any)
			merged, present := set["auto-merge"]
			if present != test.merged || present && merged != true || !reflect.DeepEqual(set["elem"], []any{"192.0.2.18"}) ||
				!reflect.DeepEqual(chain["dev"], []any{"test0", "test1"}) || chain["handle"] != json.Number("8") {
				t.Fatal("binding lost a declaration, population or object identity")
			}
		})
	}
	unavailable := errors.New("secondary observation unavailable")
	if _, err := bindNFT109Table([]byte(wire), target, func() ([]byte, error) { return nil, unavailable }); !errors.Is(err, unavailable) {
		t.Fatal("missing supplemental observation was accepted")
	}
}
