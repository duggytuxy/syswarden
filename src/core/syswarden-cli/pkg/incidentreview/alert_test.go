package incidentreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func alertFixture(t *testing.T) ([]byte, [32]byte, AlertSelection) {
	t.Helper()
	wire, err := os.ReadFile("../../../../../testdata/contracts/v5-alert-history.json")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := hex.DecodeString("ef6c3941cbbe2c1fb3a0e0d0955b58a5eaa2243ac2a4dc24d3f7f3f23a5b9c9c")
	if err != nil {
		t.Fatal(err)
	}
	selection := AlertSelection{
		Scope: strings.Repeat("a", 64), Revision: 1, Cluster: "cluster.fixture.1", Node: "node.fixture.1",
		Epoch: "generation.fixture.1", Incident: "evaluation.89d3fa2309fc15f6af77cfa2189799a7e4978119e78ad46b6316a0c3dc11c827",
	}
	return bytes.TrimSuffix(wire, []byte{'\n'}), [32]byte(pin), selection
}

func TestAlertTextSharedHistory(t *testing.T) {
	raw, pin, selection := alertFixture(t)
	var f alertFrame
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{f.At, f.Until - 1} {
		got, err := AlertText(raw, pin, selection, time.Unix(at, 0))
		if err != nil || got != strings.Join(f.Lines, "\n")+"\n" || !strings.Contains(got, "Intent block / severity high / inputs bound\n") ||
			!strings.HasSuffix(got, "Enforcement: unverified\n") {
			t.Fatal("explanation changed", err)
		}
	}
}

func TestAlertTextRequiresExactSelection(t *testing.T) {
	raw, pin, selection := alertFixture(t)
	const at = 1767225602
	reject := func(b []byte, expected [32]byte, s AlertSelection, now int64) {
		t.Helper()
		if got, err := AlertText(b, expected, s, time.Unix(now, 0)); err == nil || got != "" {
			t.Fatal("released invalid review")
		}
	}
	reject(raw, pin, selection, at-1)
	reject(raw, pin, selection, at+59)
	reject(raw, [32]byte{}, selection, at)
	reject(raw, sha256.Sum256(nil), selection, at)
	for _, change := range []func(*AlertSelection){
		func(a *AlertSelection) { a.Scope = strings.Repeat("b", 64) }, func(a *AlertSelection) { a.Revision++ },
		func(a *AlertSelection) { a.Cluster = "other" }, func(a *AlertSelection) { a.Node = "other" },
		func(a *AlertSelection) { a.Epoch = "later" }, func(a *AlertSelection) { a.Incident = "other" },
	} {
		other := selection
		change(&other)
		reject(raw, pin, other, at)
	}
	for _, wire := range []string{
		string(raw) + "\n", strings.Repeat("x", 2049),
		strings.Replace(string(raw), "{", "{\"Revision\":1,", 1),
		strings.Replace(string(raw), "v1", "v2", 1),
		strings.Replace(string(raw), "1767225661", "1767225693", 1),
		strings.Replace(string(raw), "Event: ", "Event: 0", 1),
		strings.Replace(string(raw), "Decision: ", "Decision: f", 1),
		strings.Replace(string(raw), "Intent block", "Intent \\u001bblock", 1),
		strings.Replace(string(raw), "Intent block", strings.Repeat("x", 81), 1),
		strings.Replace(string(raw), "unverified", "verified", 1),
	} {
		reject([]byte(wire), sha256.Sum256([]byte(wire)), selection, at)
	}
}
