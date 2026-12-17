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

func responseFixture(t *testing.T) ([]byte, [32]byte, responseFrame) {
	t.Helper()
	wire, err := os.ReadFile("../../../../../testdata/contracts/v5-response-incident.json")
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.TrimSuffix(wire, []byte("\n"))
	pin, err := hex.DecodeString("ec35f1de08cf376c3608de602115d0f9ab93b368e6e15c96e5561102940c0746")
	if err != nil {
		t.Fatal(err)
	}
	var f responseFrame
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return raw, [32]byte(pin), f
}

func TestResponseTextSharedHistory(t *testing.T) {
	raw, pin, f := responseFixture(t)
	const subject = "390db14f949a283c7ff440c56adbb98deb8079b80eaadf5269c4dc4f551709f5"
	for _, at := range []int64{f.At, f.Until - 1} {
		got, err := ResponseText(raw, pin, strings.Repeat("a", 64), subject, 1, time.Unix(at, 0))
		if err != nil || got != strings.Join(f.Lines, "\n")+"\n" ||
			!strings.Contains(got, "History verified / Observation redacted / Rollback not_applicable\n") ||
			!strings.HasSuffix(got, "Current protection unverified\n") {
			t.Fatal("response history differs from core", err)
		}
	}
}

func TestResponseTextSelectionAndBounds(t *testing.T) {
	encode := func(f responseFrame) []byte {
		t.Helper()
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	reject := func(raw []byte, pin [32]byte, selection responseFrame, at int64) {
		t.Helper()
		got, err := ResponseText(raw, pin, selection.Scope, selection.Subject, selection.Revision, time.Unix(at, 0))
		if err == nil || got != "" {
			t.Fatal("released invalid response history")
		}
	}
	raw, pin, f := responseFixture(t)
	reject(raw, [32]byte{}, f, f.At)
	reject(raw, sha256.Sum256(nil), f, f.At)
	reject(raw, pin, f, f.At-1)
	reject(raw, pin, f, f.Until)
	other := f
	other.Until = f.At + 90
	longest := encode(other)
	if got, err := ResponseText(longest, sha256.Sum256(longest), other.Scope, other.Subject, other.Revision, time.Unix(other.Until-1, 0)); err != nil || got == "" {
		t.Fatal("valid 90-second review refused", err)
	}
	other = f
	other.Scope = f.Subject
	reject(raw, pin, other, f.At)
	other = f
	other.Subject = f.Scope
	reject(raw, pin, other, f.At)
	other = f
	other.Revision++
	reject(raw, pin, other, f.At)

	// A matching digest and selection cannot authorize a malformed frame.
	for _, change := range []func(*responseFrame){
		func(x *responseFrame) { x.Scope = strings.Repeat("0", 64) },
		func(x *responseFrame) { x.Scope = strings.ToUpper(x.Scope) },
		func(x *responseFrame) { x.Subject = strings.Repeat("0", 64) },
		func(x *responseFrame) { x.Subject = strings.ToUpper(x.Subject) },
		func(x *responseFrame) { x.Subject = x.Subject[:63] },
		func(x *responseFrame) { x.Revision = 0 },
		func(x *responseFrame) { x.At, x.Until = 0, 1 },
		func(x *responseFrame) { x.Until = x.At + 91 },
		func(x *responseFrame) { x.At, x.Until = 253402300799, 253402300800 },
		func(x *responseFrame) { x.Lines = x.Lines[:8] },
		func(x *responseFrame) { x.Lines = append(x.Lines, "History extra") },
		func(x *responseFrame) { x.Lines[0], x.Lines[1] = x.Lines[1], x.Lines[0] },
		func(x *responseFrame) { x.Lines[7] = "History " + strings.Repeat("x", 73) },
		func(x *responseFrame) { x.Lines[8] = "Current protection verified" },
	} {
		bad := f
		bad.Lines = append([]string(nil), f.Lines...)
		change(&bad)
		wire := encode(bad)
		reject(wire, sha256.Sum256(wire), bad, bad.At)
	}
}

func TestResponseTextRequiresCanonicalInertLines(t *testing.T) {
	raw, _, f := responseFixture(t)
	valid := string(raw)
	for name, wire := range map[string]string{
		"empty":           "",
		"oversize":        strings.Repeat(" ", 2049),
		"unknown schema":  strings.Replace(valid, ".v1", ".v2", 1),
		"trailing space":  valid + " ",
		"extra field":     strings.Replace(valid, "{", `{"Raw":1,`, 1),
		"duplicate field": strings.Replace(valid, "{", `{"Revision":1,`, 1),
		"case alias":      strings.Replace(valid, "Lines", "lines", 1),
		"escape":          strings.Replace(valid, "block", `\u001bblock`, 1),
		"line break":      strings.Replace(valid, "block", `block\n`, 1),
		"markup":          strings.Replace(valid, "block", "[red]", 1),
		"non-ASCII":       strings.Replace(valid, "block", "\u00e9", 1),
		"equals":          strings.Replace(valid, "block", "block=1", 1),
	} {
		t.Run(name, func(t *testing.T) {
			data := []byte(wire)
			got, err := ResponseText(data, sha256.Sum256(data), f.Scope, f.Subject, f.Revision, time.Unix(f.At, 0))
			if err == nil || got != "" {
				t.Fatal("released noncanonical or unsafe history")
			}
		})
	}
}

func TestResponseTextRejectsPinnedSubstitutions(t *testing.T) {
	_, _, f := responseFixture(t)
	for _, change := range []struct {
		index int
		line  string
	}{
		{0, "Journal sequence 01 / Clock unknown"},
		{0, "Journal sequence 0 / Clock unknown"},
		{0, "Journal sequence 18446744073709551615 / Clock unknown"},
		{0, "Journal sequence 18446744073709551616 / Clock unknown"},
		{0, "Journal sequence 1 / Clock trusted"},
		{1, "Receipt UTC 1969-12-31T23:59:59Z"},
		{1, "Receipt UTC 2026-02-29T00:00:00Z"},
		{1, "Receipt UTC 2026-01-01T00:00:01.100Z"},
		{2, "Evaluation UTC 2026-01-01T00:00:02-00:00"},
		{2, "Evaluation UTC 2026-01-01T00:00:02Z / private"},
		{3, "Decision block / Severity high / Target private"},
		{3, "Decision blocked / Severity high"},
		{3, "Decision stale / Severity critical"},
		{3, "Decision missing/block / Severity high"},
		{3, "Decision allow / Severity rejected/high"},
		{4, "Evaluations 0 / Unbound 0 / Missing claims 0"},
		{4, "Evaluations 1 / Unbound 1 / Missing claims 0"},
		{4, "Evaluations 33 / Unbound 0 / Missing claims 0"},
		{4, "Evaluations 1 / Unbound 0 / Missing claims 256"},
		{4, "Evaluations 1 / Unbound 0 / Missing claims 00"},
		{5, "Sources missing 65 / Contradictions 0 / Degraded true"},
		{5, "Sources missing 0 / Contradictions 256 / Degraded true"},
		{5, "Sources missing 1 / Contradictions 0 / Degraded false"},
		{6, "Playbook temporary_network_block / target"},
		{7, "History verified / Observation present / Rollback not_applicable"},
		{7, "History verified / Observation redacted / Rollback missing"},
		{7, "History pending / Observation redacted / Rollback not_applicable"},
		{7, "History rolled_back / Observation redacted / Rollback present"},
		{7, "History verified / Observation " + strings.Repeat("a", 32)},
		{8, "Redacted evidence / Completeness unknown / Current protection verified"},
	} {
		bad := f
		bad.Lines = append([]string(nil), f.Lines...)
		bad.Lines[change.index] = change.line
		raw, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ResponseText(raw, sha256.Sum256(raw), f.Scope, f.Subject, f.Revision, time.Unix(f.At, 0))
		if err == nil || got != "" {
			t.Fatalf("released substituted line %q", change.line)
		}
	}
}

func TestResponseLineVariants(t *testing.T) {
	_, _, f := responseFixture(t)
	lines := f.Lines
	lines[0] = "Journal sequence 18446744073709551614 / Clock unsynchronized"
	lines[1] = "Receipt UTC 1970-01-01T00:00:00.000000001Z"
	lines[2] = "Evaluation UTC 2026-01-01T00:00:02.123Z"
	lines[4] = "Evaluations 32 / Unbound 31 / Missing claims 223"
	lines[5] = "Sources missing 64 / Contradictions 1 / Degraded true"
	lines[6] = "Playbook temporary_outbound_isolation"
	lines[7] = "History rolled_back / Observation redacted / Rollback redacted"
	for _, decision := range []string{
		"Decision stale/allow / Severity partial/informational",
		"Decision partial/observe / Severity stale/medium",
		"Decision missing / Severity unavailable",
		"Decision rejected / Severity not_applicable",
	} {
		lines[3] = decision
		if !validResponseLines(lines) {
			t.Fatal("lost valid field availability", decision)
		}
	}
	lines[6] = "Playbook artifact_quarantine"
	if validResponseLines(lines) {
		t.Fatal("quarantine acquired network rollback")
	}
	lines[0] = "Journal sequence 1 / Clock synchronized"
	lines[3] = "Decision observe / Severity low"
	lines[4] = "Evaluations 1 / Unbound 0 / Missing claims 0"
	lines[5] = "Sources missing 0 / Contradictions 0 / Degraded false"
	lines[7] = "History pending / Observation missing / Rollback not_applicable"
	if !validResponseLines(lines) {
		t.Fatal("valid pending quarantine refused")
	}
}
