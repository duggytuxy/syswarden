package v5

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
)

func triageExample() Triage {
	return Triage{
		Schema: TriageSchema, Scope: strings.Repeat("a", 64), Selection: strings.Repeat("b", 64),
		Revision: 1, At: 1, Until: 2, Group: "all", Peers: 1,
		Events: []TriageEvent{{
			EventRef: strings.Repeat("c", 64), Bucket: strings.Repeat("d", 64),
			ReceivedAt: "1970-01-01T00:00:01.999999999Z", Receipt: Present, Layer: "L4", Severity: "high",
		}},
	}
}

func roundTripTriage(t *testing.T, want Triage) string {
	t.Helper()
	raw, err := EncodeTriage(want)
	if err != nil || len(raw) > 512<<10 {
		t.Fatal("invalid triage encoding", err)
	}
	got, err := DecodeTriage(raw)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("triage round trip changed the selection or events", err)
	}
	return string(raw)
}

func rejectTriageBytes(t *testing.T, raw []byte) {
	t.Helper()
	got, err := DecodeTriage(raw)
	if err != ErrInvalidTriage || !reflect.DeepEqual(got, Triage{}) {
		t.Fatal("invalid triage was accepted or returned partial data")
	}
}

func rejectTriage(t *testing.T, v Triage) {
	t.Helper()
	if raw, err := EncodeTriage(v); raw != nil || err != ErrInvalidTriage {
		t.Fatal("invalid triage encoded")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	rejectTriageBytes(t, raw)
}

func TestTriageCanonical(t *testing.T) {
	const golden = `{"Schema":"syswarden.fleet-triage.v1",` +
		`"Scope":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
		`"Selection":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",` +
		`"Revision":1,"At":1,"Until":2,"Group":"all","Peers":1,"Gaps":0,"Events":[{` +
		`"EventRef":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",` +
		`"Bucket":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",` +
		`"ReceivedAt":"1970-01-01T00:00:01.999999999Z","Receipt":"present","Layer":"L4","Severity":"high"}]}`
	if roundTripTriage(t, triageExample()) != golden {
		t.Fatal("triage wire contract changed")
	}
	for name, input := range map[string]string{
		"empty":                 "",
		"truncated":             golden[:len(golden)-1],
		"whitespace":            golden + " ",
		"second document":       golden + "{}",
		"oversized":             golden + strings.Repeat(" ", (512<<10)-len(golden)+1),
		"wrong casing":          strings.Replace(golden, "Scope", "scope", 1),
		"missing zero":          strings.Replace(golden, `"Gaps":0,`, "", 1),
		"null zero":             strings.Replace(golden, `"Gaps":0`, `"Gaps":null`, 1),
		"duplicate":             strings.Replace(golden, `"Gaps":0`, `"Gaps":0,"Gaps":0`, 1),
		"extra":                 strings.Replace(golden, `"Gaps":0`, `"Gaps":0,"Extra":0`, 1),
		"reordered":             strings.Replace(golden, `"At":1,"Until":2`, `"Until":2,"At":1`, 1),
		"revision overflow":     strings.Replace(golden, `"Revision":1`, `"Revision":18446744073709551616`, 1),
		"missing event field":   strings.Replace(golden, `"Layer":"L4",`, "", 1),
		"duplicate event field": strings.Replace(golden, `"Layer":"L4"`, `"Layer":"L4","Layer":"L4"`, 1),
		"extra event field":     strings.Replace(golden, `"Layer":"L4"`, `"Layer":"L4","Extra":0`, 1),
		"escaped value":         strings.Replace(golden, "L4", `\u004c4`, 1),
		"malformed event":       strings.Replace(golden, `"Layer":"L4"`, `"Layer":{}`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			rejectTriageBytes(t, []byte(input))
		})
	}
}

func TestTriageLimits(t *testing.T) {
	v := triageExample()
	v.Events = []TriageEvent{}
	for _, group := range []string{"all", "external", "internal", "needs_classification"} {
		v.Group = group
		roundTripTriage(t, v)
	}
	v.Revision, v.At, v.Until = math.MaxUint64, 253402300709, 253402300799
	v.Peers, v.Gaps = 512, 512
	event := TriageEvent{
		Bucket: strings.Repeat("e", 64), ReceivedAt: "9999-12-31T23:58:29.999999999Z",
		Receipt: Stale, Layer: "partial/L7", Severity: "stale/informational",
	}
	for i := 1025; i > 0; i-- {
		event.EventRef = fmt.Sprintf("%064x", i)
		v.Events = append(v.Events, event)
	}
	rejectTriage(t, v)
	v.Events = v.Events[:1024]
	roundTripTriage(t, v)
}

func TestTriageFieldsAndBuckets(t *testing.T) {
	v := triageExample()
	for _, state := range []string{Missing, Unavailable, Rejected, NotApplicable} {
		v.Events[0].Layer, v.Events[0].Severity = state, state
		roundTripTriage(t, v)
	}
	v.Events[0].Layer, v.Events[0].Severity = "stale/L2", "partial/critical"
	other := v.Events[0]
	other.EventRef, other.Receipt, other.ReceivedAt = strings.Repeat("e", 64), Stale, "1970-01-01T00:00:00Z"
	v.Events = append(v.Events, other)
	roundTripTriage(t, v)
	v.Events[1].Layer = "L2"
	rejectTriage(t, v)
	v.Events[1].Layer, v.Events[1].Severity = "stale/L2", "critical"
	rejectTriage(t, v)
	v.Events[1].Bucket = strings.Repeat("f", 64)
	roundTripTriage(t, v)
	v.Events[1].EventRef = v.Events[0].EventRef
	rejectTriage(t, v)
}

func TestTriageInvalid(t *testing.T) {
	zero := strings.Repeat("0", 64)
	for name, change := range map[string]func(*Triage){
		"schema":           func(v *Triage) { v.Schema = EventSchema },
		"scope":            func(v *Triage) { v.Scope = zero },
		"selection":        func(v *Triage) { v.Selection = zero },
		"uppercase":        func(v *Triage) { v.Selection = strings.Repeat("F", 64) },
		"revision":         func(v *Triage) { v.Revision = 0 },
		"time":             func(v *Triage) { v.At = 0 },
		"deadline":         func(v *Triage) { v.Until = v.At },
		"overlong":         func(v *Triage) { v.Until = v.At + 91 },
		"year overflow":    func(v *Triage) { v.At, v.Until = 253402300799, 253402300800 },
		"group":            func(v *Triage) { v.Group = "unknown" },
		"missing peers":    func(v *Triage) { v.Peers = 0 },
		"excess peers":     func(v *Triage) { v.Peers = 513 },
		"negative gaps":    func(v *Triage) { v.Gaps = -1 },
		"excess gaps":      func(v *Triage) { v.Gaps = 2 },
		"null events":      func(v *Triage) { v.Events = nil },
		"key":              func(v *Triage) { v.Events[0].EventRef = zero },
		"bucket":           func(v *Triage) { v.Events[0].Bucket = zero },
		"short digest":     func(v *Triage) { v.Events[0].EventRef = "a" },
		"nonhex digest":    func(v *Triage) { v.Events[0].Bucket = strings.Repeat("g", 64) },
		"pre-epoch":        func(v *Triage) { v.Events[0].ReceivedAt = "1969-12-31T23:59:59Z" },
		"future":           func(v *Triage) { v.Events[0].ReceivedAt = "1970-01-01T00:00:02Z" },
		"offset":           func(v *Triage) { v.Events[0].ReceivedAt = "1970-01-01T00:00:01+00:00" },
		"fraction":         func(v *Triage) { v.Events[0].ReceivedAt = "1970-01-01T00:00:01.10Z" },
		"receipt":          func(v *Triage) { v.Events[0].Receipt = Partial },
		"layer":            func(v *Triage) { v.Events[0].Layer = "L1" },
		"severity":         func(v *Triage) { v.Events[0].Severity = "urgent" },
		"explicit present": func(v *Triage) { v.Events[0].Layer = "present/L4" },
		"missing content":  func(v *Triage) { v.Events[0].Layer = "missing/L2" },
		"empty qualifier":  func(v *Triage) { v.Events[0].Layer = "rejected/" },
		"bare stale":       func(v *Triage) { v.Events[0].Severity = Stale },
		"empty partial":    func(v *Triage) { v.Events[0].Severity = "partial/" },
		"wrong domain":     func(v *Triage) { v.Events[0].Severity = "stale/L4" },
		"extra qualifier":  func(v *Triage) { v.Events[0].Severity = "partial/stale/high" },
	} {
		t.Run(name, func(t *testing.T) {
			v := triageExample()
			change(&v)
			rejectTriage(t, v)
		})
	}
}
