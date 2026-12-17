package v5

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
)

func coverageTriageExample() CoverageTriage {
	v := triageExample()
	v.Schema, v.Peers, v.Gaps = CoverageTriageSchema, 2, 1
	return CoverageTriage{Triage: v, Coverage: TriageCoverage{
		Missing: 1, Deferred: 1,
		Logs: SourceCounts{Observed: 1}, Audit: SourceCounts{Degraded: 1},
		Notifications: SourceCounts{Unavailable: 1}, Reconciliation: SourceCounts{Observed: 1},
		Filtering: SourceCounts{Unknown: 1},
	}}
}

func roundTripCoverageTriage(t *testing.T, want CoverageTriage) []byte {
	t.Helper()
	raw, err := EncodeCoverageTriage(want)
	if err != nil || len(raw) > 512<<10 {
		t.Fatal("invalid coverage triage encoding", err)
	}
	got, err := DecodeCoverageTriage(raw)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("coverage triage round trip changed the document", err)
	}
	return raw
}

func rejectCoverageTriageBytes(t *testing.T, raw []byte) {
	t.Helper()
	got, err := DecodeCoverageTriage(raw)
	if err != ErrInvalidTriage || !reflect.DeepEqual(got, CoverageTriage{}) {
		t.Fatal("invalid coverage triage was accepted or returned partial data")
	}
}

func rejectCoverageTriage(t *testing.T, v CoverageTriage) {
	t.Helper()
	if raw, err := EncodeCoverageTriage(v); raw != nil || err != ErrInvalidTriage {
		t.Fatal("invalid coverage triage encoded")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	rejectCoverageTriageBytes(t, raw)
}

func TestTriageCoverageCanonical(t *testing.T) {
	legacy, err := os.ReadFile("../../alertview/testdata/triage.json")
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile("../../alertview/testdata/triage-coverage.json")
	if err != nil {
		t.Fatal(err)
	}
	v := coverageTriageExample()
	v.Triage, err = DecodeTriage(legacy)
	if err != nil {
		t.Fatal(err)
	}
	v.Schema = CoverageTriageSchema
	if !bytes.Equal(roundTripCoverageTriage(t, v), golden) {
		t.Fatal("coverage triage wire contract changed")
	}
	rejectTriageBytes(t, golden)
	rejectCoverageTriageBytes(t, legacy)
	rejectTriage(t, v.Triage)
	rejectCoverageTriageBytes(t, bytes.Replace(legacy, []byte(TriageSchema), []byte(CoverageTriageSchema), 1))
	v.Schema = TriageSchema
	rejectCoverageTriage(t, v)
	rejectTriageBytes(t, bytes.Replace(golden, []byte(CoverageTriageSchema), []byte(TriageSchema), 1))
}

func TestTriageCoverageStrictBytes(t *testing.T) {
	raw := string(roundTripCoverageTriage(t, coverageTriageExample()))
	for name, input := range map[string]string{
		"empty":              "",
		"truncated":          raw[:len(raw)-1],
		"trailing newline":   raw + "\n",
		"second document":    raw + "{}",
		"oversized":          raw + strings.Repeat(" ", (512<<10)-len(raw)+1),
		"future schema":      strings.Replace(raw, CoverageTriageSchema, "syswarden.fleet-triage.v3", 1),
		"duplicate coverage": strings.Replace(raw, `"Coverage":`, `"Coverage":{},"Coverage":`, 1),
		"extra member":       strings.Replace(raw, `"Coverage":`, `"Extra":0,"Coverage":`, 1),
		"extra source":       strings.Replace(raw, `"Logs":`, `"Extra":{},"Logs":`, 1),
		"extra state":        strings.Replace(raw, `"Unknown":`, `"Extra":0,"Unknown":`, 1),
		"wrong case":         strings.Replace(raw, "Notifications", "notifications", 1),
		"missing zero":       strings.Replace(raw, `"NotRequested":0,`, "", 1),
		"null zero":          strings.Replace(raw, `"Unknown":0`, `"Unknown":null`, 1),
		"duplicate state":    strings.Replace(raw, `"Observed":1`, `"Observed":1,"Observed":1`, 1),
		"reordered":          strings.Replace(raw, `"Missing":1,"NotRequested":0`, `"NotRequested":0,"Missing":1`, 1),
		"fraction":           strings.Replace(raw, `"Deferred":1`, `"Deferred":1.0`, 1),
		"overflow":           strings.Replace(raw, `"Observed":1`, `"Observed":9223372036854775808`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			rejectCoverageTriageBytes(t, []byte(input))
		})
	}
}

func TestTriageCoverageInvalid(t *testing.T) {
	for name, change := range map[string]func(*CoverageTriage){
		"bad selection":          func(v *CoverageTriage) { v.Selection = "" },
		"bad event":              func(v *CoverageTriage) { v.Events[0].Receipt = Partial },
		"null events":            func(v *CoverageTriage) { v.Events = nil },
		"excess peers":           func(v *CoverageTriage) { v.Peers, v.Coverage.Missing = 513, 512 },
		"unaccounted gap":        func(v *CoverageTriage) { v.Gaps = 2 },
		"too few peers":          func(v *CoverageTriage) { v.Coverage.Deferred = 0 },
		"too many peers":         func(v *CoverageTriage) { v.Coverage.NotRequested = 1 },
		"negative missing":       func(v *CoverageTriage) { v.Gaps, v.Coverage.Missing, v.Coverage.Deferred = 0, -1, 3 },
		"negative not requested": func(v *CoverageTriage) { v.Coverage.NotRequested, v.Coverage.Deferred = -1, 2 },
		"negative deferred":      func(v *CoverageTriage) { v.Coverage.NotRequested, v.Coverage.Deferred = 2, -1 },
		"wrapped peers": func(v *CoverageTriage) {
			v.Coverage.Missing, v.Coverage.NotRequested, v.Coverage.Deferred = math.MaxInt, math.MaxInt, 4
		},
		"wrapped source": func(v *CoverageTriage) {
			v.Coverage.Logs = SourceCounts{Observed: math.MaxInt, Degraded: math.MaxInt, Unknown: 3}
		},
		"logs":                         func(v *CoverageTriage) { v.Coverage.Logs = SourceCounts{Observed: -1, Degraded: 2} },
		"audit":                        func(v *CoverageTriage) { v.Coverage.Audit = SourceCounts{Degraded: -1, Unknown: 2} },
		"notifications":                func(v *CoverageTriage) { v.Coverage.Notifications = SourceCounts{Unavailable: -1, Unknown: 2} },
		"reconciliation":               func(v *CoverageTriage) { v.Coverage.Reconciliation = SourceCounts{Observed: 2, Unknown: -1} },
		"filtering":                    func(v *CoverageTriage) { v.Coverage.Filtering = SourceCounts{} },
		"counts include missing peers": func(v *CoverageTriage) { v.Coverage.Logs.Observed = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			v := coverageTriageExample()
			change(&v)
			rejectCoverageTriage(t, v)
		})
	}
}

func TestTriageCoverageLimits(t *testing.T) {
	v := coverageTriageExample()
	v.Events, v.Peers = []TriageEvent{}, 512
	v.Coverage = TriageCoverage{Missing: 512}
	raw := roundTripCoverageTriage(t, v)
	const logs = `"Logs":{"Observed":0,"Degraded":0,"Unavailable":0,"Unknown":0}`
	rejectCoverageTriageBytes(t, bytes.Replace(raw, []byte(logs), []byte(`"Logs":null`), 1))
	rejectCoverageTriageBytes(t, bytes.Replace(raw, []byte(logs+","), nil, 1))

	v.Gaps = 0
	row := SourceCounts{Observed: 500, Degraded: 9, Unavailable: 2, Unknown: 1}
	v.Coverage = TriageCoverage{
		NotRequested: 511, Deferred: 1,
		Logs: row, Audit: row, Notifications: row, Reconciliation: row, Filtering: row,
	}
	event := triageExample().Events[0]
	for i := 1; i <= 1025; i++ {
		event.EventRef = fmt.Sprintf("%064x", i)
		v.Events = append(v.Events, event)
	}
	rejectCoverageTriage(t, v)
	v.Events = v.Events[:1024]
	roundTripCoverageTriage(t, v)
}
