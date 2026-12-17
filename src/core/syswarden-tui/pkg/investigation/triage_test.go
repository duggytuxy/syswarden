package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func keyboardTriage() triageFrame {
	// Equal key prefixes and nonadjacent repetitions exercise exact matching.
	pin := func(n int) string { return fmt.Sprintf("%064x", n) }
	return triageFrame{
		Schema: "syswarden.fleet-triage.v1", Scope: pin(10), Selection: pin(11),
		Revision: 7, At: 1735689600, Until: 1735689690, Group: "needs_classification", Peers: 3, Gaps: 2,
		Events: triageEvents{
			{pin(1), pin(20), "2025-01-01T00:00:00.999999999Z", "present", "L4", "high"},
			{pin(2), pin(21), "2024-12-30T00:00:00Z", "stale", "L2", "missing"},
			{pin(3), pin(20), "2025-01-01T00:00:00Z", "stale", "L4", "high"},
			{pin(4), pin(22), "2024-12-31T23:59:55Z", "present", "partial/L4", "unavailable"},
			{pin(5), pin(23), "2024-12-31T23:59:57Z", "present", "stale/L7", "rejected"},
			{pin(6), pin(24), "2024-12-31T23:59:58Z", "stale", "L7", "partial/critical"},
		},
	}
}

func triageBytes(t *testing.T, f triageFrame) []byte {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func loadKeyboardTriage(t *testing.T, v *TriageView, f triageFrame, now time.Time) {
	t.Helper()
	raw := triageBytes(t, f)
	if err := v.Replace(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now); err != nil {
		t.Fatal(err)
	}
}

func TestTriageKeyboardReview(t *testing.T) {
	f := keyboardTriage()
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadKeyboardTriage(t, &v, f, now)
	screen := func() string { return strings.Join(v.Lines(80, 24, now), "\n") }
	initial := screen()
	for _, want := range []string{"READ ONLY", "Historical", "Current enforcement unknown", "Peers 3 | Gaps 2",
		"All layers", "Events 6/6 | Groups 5/5", "Stale receipts 3", "partial/L4", "stale/L7",
		"First 2025-01-01T00:00:00Z  Last 2025-01-01T00:00:00.999999999Z"} {
		if !strings.Contains(initial, want) {
			t.Fatal("missing", want)
		}
	}
	for _, secret := range []string{f.Scope, f.Selection, f.Events[0].EventRef, f.Events[0].Bucket} {
		if strings.Contains(initial, secret) {
			t.Fatal("private digest on screen")
		}
	}
	for _, key := range []string{"up", "delete", "apply", "rollback", "ban", "p", "e", "a"} {
		v.Key(key, now)
		if screen() != initial {
			t.Fatal("unexpected action or wraparound", key)
		}
	}

	v.Key("enter", now)
	v.Key("down", now)
	v.Key("down", now)
	want := f.Events[2].EventRef
	if v.Selected(now) != want || !strings.Contains(screen(), ">    2 2025-01-01T00:00:00Z") || !strings.Contains(screen(), "Events 2 | Stale 1") {
		t.Fatal("lost individual event or stale receipt count")
	}
	f.Events[0], f.Events[1], f.Events[2] = f.Events[1], f.Events[2], f.Events[0]
	f.Revision++
	f.Selection = strings.Repeat("a", 64)
	loadKeyboardTriage(t, &v, f, now)
	if v.Selected(now) != want || !strings.Contains(screen(), ">    1 2025-01-01T00:00:00Z") {
		t.Fatal("reordering changed event focus")
	}
	v.Key("esc", now)
	if v.Selected(now) != want || !strings.Contains(screen(), ">    2 L4") {
		t.Fatal("back lost group focus")
	}
	v.Key("enter", now)
	f.Events = append(f.Events[:1], f.Events[2:]...)
	f.Revision++
	loadKeyboardTriage(t, &v, f, now)
	if v.Selected(now) == want || strings.Contains(screen(), "Received at") {
		t.Fatal("replaced a removed event in place")
	}
}

func TestTriageFilterRestoresHiddenFocus(t *testing.T) {
	f := keyboardTriage()
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadKeyboardTriage(t, &v, f, now)
	v.Key("j", now)
	v.Key("enter", now)
	v.Key("t", now)
	v.Key("enter", now)
	screen := strings.Join(v.Lines(80, 24, now), "\n")
	if v.Selected(now) != "" || !strings.Contains(screen, "Selection hidden") ||
		!strings.Contains(screen, "Events 3/6 | Groups 2/5") || !strings.Contains(screen, "Gaps 2 | L4/L7 only") ||
		strings.Contains(screen, "partial/L4") || strings.Contains(screen, "stale/L7") || strings.Contains(screen, "L2") {
		t.Fatal("filter promoted or selected a hidden layer")
	}
	f.Revision++
	f.Events[1], f.Events[5] = f.Events[5], f.Events[1]
	loadKeyboardTriage(t, &v, f, now)
	v.Key("t", now)
	if v.Selected(now) != f.Events[5].EventRef || !strings.Contains(strings.Join(v.Lines(80, 24, now), "\n"), "Received at") {
		t.Fatal("toggle lost the hidden event during refresh")
	}
	v.Key("t", now)
	v.Key("down", now)
	v.Key("j", now)
	v.Key("t", now)
	if v.Selected(now) != f.Events[1].EventRef {
		t.Fatal("explicit selection did not supersede hidden focus")
	}
	v.Key("k", now)
	if v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("previous group")
	}
	f.Revision++
	f.Events = triageEvents{}
	loadKeyboardTriage(t, &v, f, now)
	v.Key("t", now)
	v.Key("enter", now)
	if v.Selected(now) != "" || !strings.Contains(strings.Join(v.Lines(80, 24, now), "\n"), "Events 0/0 | Groups 0/0") {
		t.Fatal("empty authorized page")
	}
}

func TestTriageRejectsMalformedPages(t *testing.T) {
	for name, change := range map[string]func(*triageFrame){
		"schema":               func(f *triageFrame) { f.Schema += ".next" },
		"zero selection":       func(f *triageFrame) { f.Selection = strings.Repeat("0", 64) },
		"upper scope":          func(f *triageFrame) { f.Scope = strings.Repeat("A", 64) },
		"zero revision":        func(f *triageFrame) { f.Revision = 0 },
		"future":               func(f *triageFrame) { f.At += 2 },
		"expired":              func(f *triageFrame) { f.Until = f.At + 1 },
		"overlong":             func(f *triageFrame) { f.Until++ },
		"group":                func(f *triageFrame) { f.Group = "unknown" },
		"too many peers":       func(f *triageFrame) { f.Peers = 513 },
		"no peers":             func(f *triageFrame) { f.Peers, f.Gaps = 0, 0 },
		"gaps":                 func(f *triageFrame) { f.Gaps = f.Peers + 1 },
		"null array":           func(f *triageFrame) { f.Events = nil },
		"duplicate key":        func(f *triageFrame) { f.Events[1].EventRef = f.Events[0].EventRef },
		"zero bucket":          func(f *triageFrame) { f.Events[1].Bucket = strings.Repeat("0", 64) },
		"conflicting layer":    func(f *triageFrame) { f.Events[2].Layer = "L3" },
		"conflicting severity": func(f *triageFrame) { f.Events[2].Severity = "low" },
		"offset":               func(f *triageFrame) { f.Events[1].ReceivedAt = "2024-12-30T00:00:00+00:00" },
		"fraction":             func(f *triageFrame) { f.Events[1].ReceivedAt = "2024-12-30T00:00:00.0Z" },
		"future receipt":       func(f *triageFrame) { f.Events[1].ReceivedAt = "2025-01-01T00:00:01Z" },
		"receipt":              func(f *triageFrame) { f.Events[1].Receipt = "partial" },
		"layer":                func(f *triageFrame) { f.Events[1].Layer = "L8" },
		"layer state":          func(f *triageFrame) { f.Events[1].Layer = "present/L4" },
		"missing value":        func(f *triageFrame) { f.Events[1].Layer = "stale" },
		"extra value":          func(f *triageFrame) { f.Events[1].Layer = "missing/L2" },
		"severity":             func(f *triageFrame) { f.Events[1].Severity = "partial/L4" },
		"terminal":             func(f *triageFrame) { f.Events[1].Severity = "high\x1b[2J" },
	} {
		t.Run(name, func(t *testing.T) {
			f := keyboardTriage()
			now := time.Unix(f.At+1, 0)
			change(&f)
			raw := triageBytes(t, f)
			if _, _, err := decodeTriage(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now, triageSchemaV1); err != ErrTriage {
				t.Fatal("malformed page accepted")
			}
		})
	}
}

func TestTriageBindingAndReplay(t *testing.T) {
	for _, name := range []string{"digest", "scope", "selection", "revision", "scope change", "time regression",
		"unknown", "duplicate", "trailing", "oversize", "replay"} {
		t.Run(name, func(t *testing.T) {
			f := keyboardTriage()
			now := time.Unix(f.At+1, 0)
			var v TriageView
			loadKeyboardTriage(t, &v, f, now)
			v.Key("enter", now)
			v.Key("t", now)
			prior := triageBytes(t, f)
			f.Revision++
			if name == "scope change" {
				f.Scope = strings.Repeat("c", 64)
			}
			if name == "time regression" {
				f.At--
				f.Until--
				f.Events = triageEvents{}
			}
			raw := triageBytes(t, f)
			switch name {
			case "scope":
				f.Scope = strings.Repeat("a", 64)
			case "selection":
				f.Selection = strings.Repeat("b", 64)
			case "revision":
				f.Revision++
			case "unknown":
				raw = append([]byte("{\"Extra\":true,"), raw[1:]...)
			case "duplicate":
				raw = append([]byte("{\"Peers\":3,"), raw[1:]...)
			case "trailing":
				raw = append(raw, '\n')
			case "oversize":
				raw = bytes.Repeat([]byte{' '}, triageMaxBytes+1)
			case "replay":
				raw = prior
				f.Revision--
			}
			hash := sha256.Sum256(raw)
			if name == "digest" {
				hash[0] ^= 1
			}
			if v.Replace(raw, hash, f.Scope, f.Selection, f.Revision, now) != ErrTriage || v.Selected(now) != "" ||
				!strings.Contains(strings.Join(v.Lines(80, 24, now), "\n"), "triage unavailable") {
				t.Fatal("rejected update disclosed data")
			}
			f = keyboardTriage()
			if v.Replace(prior, sha256.Sum256(prior), f.Scope, f.Selection, f.Revision, now) != ErrTriage {
				t.Fatal("invalid update reset revision")
			}
		})
	}
}

func TestTriageExpiryAndClock(t *testing.T) {
	f := keyboardTriage()
	now := time.Unix(f.At+1, 0)
	expiry := time.Unix(f.Until, 0)
	for _, operation := range []string{"key", "resize", "selected", "rollback", "denial"} {
		var v TriageView
		loadKeyboardTriage(t, &v, f, now)
		switch operation {
		case "key":
			v.Key("enter", expiry)
		case "resize":
			v.Lines(1, 1, expiry)
		case "selected":
			if v.Selected(expiry.Add(-time.Nanosecond)) == "" || v.Selected(expiry) != "" {
				t.Fatal("exclusive deadline")
			}
		case "rollback":
			v.Key("down", now.Add(-time.Nanosecond))
		case "denial":
			v.Invalidate()
		}
		if len(v.page.groups) != 0 || v.Selected(now) != "" {
			t.Fatal("retained expired page", operation)
		}
	}
}

func TestTriageBoundedLayout(t *testing.T) {
	for _, oneBucket := range []bool{false, true} {
		f := keyboardTriage()
		now := time.Unix(f.At+1, 0)
		e := f.Events[0]
		e.Layer, e.Severity, e.Receipt = "not_applicable", "partial/informational", "stale"
		f.Events = triageEvents{}
		for i := 1; i <= triageMaxEvents; i++ {
			e.EventRef = fmt.Sprintf("%064x", i)
			if !oneBucket {
				e.Bucket = e.EventRef
			}
			f.Events = append(f.Events, e)
		}
		var v TriageView
		loadKeyboardTriage(t, &v, f, now)
		if oneBucket {
			v.Key("enter", now)
		}
		for range triageMaxEvents {
			v.Key("down", now)
		}
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}, {50, 9}, {1, 1}, {0, 0}} {
			lines := v.Lines(size[0], size[1], now)
			if len(lines) > size[1] {
				t.Fatal("height", size)
			}
			for _, line := range lines {
				if len(line) > size[0] || strings.ContainsAny(line, "\x1b\r\n\t") {
					t.Fatal("line", size, line)
				}
			}
			if size[0] >= 80 && (!strings.Contains(strings.Join(lines, "\n"), "> 1024") || v.Selected(now) != e.EventRef) {
				t.Fatal("lost selection", size)
			}
		}
		e.EventRef = strings.Repeat("a", 64)
		f.Events = append(f.Events, e)
		f.Revision++
		raw := triageBytes(t, f)
		if len(raw) >= triageMaxBytes || v.Replace(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now) != ErrTriage {
			t.Fatal("event allocation bound")
		}
	}
}
