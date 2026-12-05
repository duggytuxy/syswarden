//go:build linux

package system

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRPMRescueNativeDNF4ExchangeBindsBothViewsAndPreviousStage(t *testing.T) {
	source, candidate := strings.Repeat("a", 64), strings.Repeat("b", 64)
	first, second := strings.Repeat("c", 64), strings.Repeat("d", 64)
	selected := nativeRPMDNF4Selection{SourceArchive: source, CandidateArchive: candidate, Reason: "user", Rows: []nativeRPMDNF4Row{{"upgrade", "incoming"}, {"upgraded", "outgoing"}}, RPMRows: []nativeRPMDNF4Row{{"add", "incoming"}, {"remove", "outgoing"}}}
	x := nativeDNF4Exchange{execution: strings.Repeat("e", 64), selected: selected}
	makeWire := func(phase, nonce, predecessor string, rpmRows []nativeRPMDNF4Row) []byte {
		t.Helper()
		value := map[string]any{"execution": x.execution, "nonce": nonce, "predecessor": predecessor, "schema": "syswarden-dnf4-native-request/v1", "stage": phase, "selection": map[string]any{"candidate_archive": candidate, "reason": "user", "rows": selected.Rows, "rpm_rows": rpmRows, "source_archive": source}}
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	initial := makeWire("resolved", first, "", nil)
	if _, err := x.validate(initial, "resolved"); err != nil {
		t.Fatal(err)
	}
	x.predecessor = first
	good := makeWire("pre-transaction", second, first, selected.RPMRows)
	if _, err := x.validate(good, "pre-transaction"); err != nil {
		t.Fatal(err)
	}
	for _, wire := range [][]byte{initial, makeWire("pre-transaction", first, first, selected.RPMRows), makeWire("pre-transaction", second, "", selected.RPMRows), makeWire("pre-transaction", second, first, nil), makeWire("pre-transaction", second, first, []nativeRPMDNF4Row{{"add", "other"}, {"remove", "outgoing"}}), append(append([]byte(nil), good...), '\n')} {
		if _, err := x.validate(wire, "pre-transaction"); err == nil {
			t.Fatal("mismatched DNF4 authorization accepted")
		}
	}
	x.consumed = true
	if _, err := x.validate(good, "pre-transaction"); err == nil {
		t.Fatal("consumed native authorization accepted a replay")
	}
}
