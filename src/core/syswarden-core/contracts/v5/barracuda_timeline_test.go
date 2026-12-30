package v5

import (
	"bytes"
	"strings"
	"testing"
)

func TestBarracudaTimelineCanonicalCounts(t *testing.T) {
	valid := BarracudaTimeline{Schema: BarracudaTimelineSchema, FirstDenials: 1, NewDenials: 256, Later: 256, LaterClients: 1}
	const wire = `{"schema":"syswarden.barracuda-timeline.v1","first_denials":1,"new_denials":256,"no_prior_denial":0,"earlier":0,"same_time":0,"later":256,"clock_conflict":0,"clients_with_later_denials":1}` + "\n"
	encoded, err := EncodeBarracudaTimeline(valid)
	if err != nil || !bytes.Equal(encoded, []byte(wire)) {
		t.Fatal("wire drift", err)
	}
	if got, err := DecodeBarracudaTimeline(encoded); err != nil || got != valid {
		t.Fatal("round trip", err)
	}
	for _, change := range []func(*BarracudaTimeline){
		func(r *BarracudaTimeline) { r.Schema += "0" },
		func(r *BarracudaTimeline) { r.FirstDenials = 0 },
		func(r *BarracudaTimeline) { r.LaterClients = 2 },
		func(r *BarracudaTimeline) { r.LaterClients = 0 },
		func(r *BarracudaTimeline) { r.NoBaseline = 1 },
		func(r *BarracudaTimeline) { r.Later = 257; r.NewDenials = 257 },
		func(r *BarracudaTimeline) { r.Equal = -1; r.Unordered = 1 },
		func(r *BarracudaTimeline) { r.NoBaseline = 256; r.Later = 0 },
	} {
		r := valid
		change(&r)
		if b, err := EncodeBarracudaTimeline(r); err == nil || b != nil {
			t.Fatal("invalid counters", r)
		}
	}
	for _, raw := range []string{wire + wire, wire[:len(wire)-1], strings.Repeat("x", 513),
		strings.Replace(wire, `"new_denials":256`, `"new_denials":255`, 1),
		strings.Replace(wire, `"earlier":0,`, "", 1), strings.Replace(wire, "{", `{"earlier":0,`, 1),
		strings.Replace(wire, "{", `{"client":"private",`, 1), strings.Replace(wire, "schema", "SCHEMA", 1)} {
		if got, err := DecodeBarracudaTimeline([]byte(raw)); err == nil || got != (BarracudaTimeline{}) {
			t.Fatal("accepted noncanonical or inconsistent timeline")
		}
	}
}
