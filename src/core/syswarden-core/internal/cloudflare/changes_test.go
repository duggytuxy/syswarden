package cloudflare

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	v5 "syswarden-core/contracts/v5"
)

func TestCloudflareChangesSeparatesLateCompletionsAndWithdrawnCounts(t *testing.T) {
	part, later, _ := replayExample()
	v6 := strings.Replace(sample, "192.0.2.1", "2001:db8::1", 1)
	gap := strings.Replace(v6, `"MatchIndex":0`, `"MatchIndex":2`, 1)
	conflict := strings.Replace(later, "demo", "other", 1)
	extra := strings.Replace(sample, "13:00:00", "13:00:04", 1)
	fresh := strings.Replace(sample, "13:00:00", "13:00:05", 1)
	raw := part + v6 + "\n" + later + extra + "\n" + sample + gap + conflict + fresh + fresh + extra
	want := v5.CloudflareChanges{Schema: v5.CloudflareChangesSchema, Exports: 3, Deliveries: 6, NewRecords: 4, Repeats: 2, Previous: 3, Retained: 1, New: 1, Completed: 1, Gaps: 1, Ambiguous: 1, Current: 3}
	for _, r := range []io.Reader{strings.NewReader(raw), bytes.NewReader(packReplay(t, raw))} {
		got, err := Changes(r, selected())
		if err != nil || got != want {
			t.Fatal(got, err)
		}
		wire, e := v5.EncodeCloudflareChanges(got)
		if e != nil || bytes.Contains(wire, []byte("demo")) || bytes.Contains(wire, []byte("2001:db8")) {
			t.Fatal("unexpected disclosure")
		}
	}
	if got, e := Changes(strings.NewReader(raw+"\n"+fresh), selected()); e != nil || got.Previous != 3 || got.Retained != 3 || got.NewRecords != 0 || got.Repeats != 1 {
		t.Fatal(got, e)
	}
	for _, r := range []io.Reader{nil, strings.NewReader(sample), strings.NewReader(raw + "\n"), strings.NewReader(raw + "\n" + strings.Replace(sample, "block", "allow", 1)), io.MultiReader(strings.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF))} {
		if got, e := Changes(r, selected()); e == nil || got != (v5.CloudflareChanges{}) {
			t.Fatal("released incomplete comparison", got)
		}
	}
}
