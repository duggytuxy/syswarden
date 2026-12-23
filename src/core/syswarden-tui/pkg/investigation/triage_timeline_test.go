package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTriageTimelineCrossReader(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	raw := triageBytes(t, f)
	opts, err := ParseTriageFilter([]string{"--timeline"})
	if err != nil {
		t.Fatal(err)
	}
	text, err := opts.CoverageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now)
	if err != nil || !strings.Contains(text, triageCoverageTable) {
		t.Fatal("missing source coverage", err)
	}
	// Core compares this same fixture to the authorized projection of
	// the signed collector page. Match all fields and each visible ordinal.
	var rows []struct {
		Group, Event                         int
		ReceivedAt, Receipt, Layer, Severity string
	}
	data, err := os.ReadFile(triageFixtureDir + "triage-timeline.json")
	if err != nil || json.Unmarshal(data, &rows) != nil || len(rows) != len(f.Events) {
		t.Fatal("invalid timeline fixture", err)
	}
	var v TriageView
	loadCoverage(t, &v, f, now)
	v.Key("i", now)
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for i, r := range rows {
		want := fmt.Sprintf("%d %s %s %d %d %s %s", i+1, r.ReceivedAt, r.Receipt, r.Group, r.Event, r.Layer, r.Severity)
		if got := strings.Join(strings.Fields(lines[len(lines)-len(rows)+i]), " "); got != want {
			t.Fatal("standalone timeline differs from core", got, want)
		}
		e := f.Events[i]
		if strings.Contains(text, e.EventRef) || strings.Contains(text, e.Bucket) || v.Selected(now) != e.EventRef {
			t.Fatal("private key displayed or focus lost")
		}
		checkCoverageLayout(t, &v, now, "Newest receipts first", "Occurrence order unknown",
			fmt.Sprintf("> %4d %s", i+1, r.ReceivedAt), r.Layer, r.Severity, "Gaps 1", "Deferred 1")
		for _, size := range [][2]int{{120, 40}, {180, 60}} {
			view := v.Lines(size[0], size[1], now)
			if strings.Replace(strings.Join(view[:len(view)-2], "\n")+"\n", ">", " ", 1) != text {
				t.Fatal("standalone and keyboard timelines disagree")
			}
		}
		v.Key("enter", now)
		checkCoverageLayout(t, &v, now, fmt.Sprintf("Group %d | %s", r.Group, r.Layer),
			fmt.Sprintf("> %4d %s", r.Event, r.ReceivedAt))
		v.Key("esc", now)
		if v.Selected(now) != e.EventRef {
			t.Fatal("return changed the selected event")
		}
		v.Key("j", now)
	}
	v.Key("esc", now)
	checkCoverageLayout(t, &v, now, ">    1 L4")
	v.Key("enter", now)
	checkCoverageLayout(t, &v, now, ">    2 "+f.Events[3].ReceivedAt)
}

func TestTriageTimelineFocus(t *testing.T) {
	f := keyboardTriage()
	// Three nonadjacent receipts tie. One is one nanosecond newer.
	f.Events[0].ReceivedAt = "2025-01-01T00:00:00.000000001Z"
	f.Events[1].ReceivedAt = f.Events[2].ReceivedAt
	f.Events[3].ReceivedAt = f.Events[2].ReceivedAt
	now := time.Unix(f.At, 0)
	var v TriageView
	loadKeyboardTriage(t, &v, f, now)
	keys := func(keys ...string) {
		for _, key := range keys {
			v.Key(key, now)
		}
	}
	keys("enter", "j", "i")
	checkCoverageLayout(t, &v, now, ">    3 2025-01-01T00:00:00Z", "partial/L4", "stale/L7")
	keys("k")
	if v.Selected(now) != f.Events[1].EventRef {
		t.Fatal("tie order followed grouped positions")
	}
	keys("t", "enter", "o", "j", "esc")
	checkCoverageLayout(t, &v, now, "Selection hidden", "L4/L7 only", "Events 3/6")
	if v.Selected(now) != "" {
		t.Fatal("filter or movement behind a summary rebound hidden selection")
	}
	f.Revision++
	f.Events[0], f.Events[1] = f.Events[1], f.Events[0]
	f.Events[0].ReceivedAt = "2024-12-30T00:00:00Z"
	loadKeyboardTriage(t, &v, f, now)
	keys("x")
	checkCoverageLayout(t, &v, now, ">    6 2024-12-30T00:00:00Z")
	if v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("reordered page lost the exact hidden event")
	}
	keys("u", "down", "x")
	if v.Selected(now) != f.Events[3].EventRef {
		t.Fatal("explicit move did not replace hidden selection")
	}
	keys("enter")
	f.Events = f.Events[:3]
	f.Revision++
	loadKeyboardTriage(t, &v, f, now)
	checkCoverageLayout(t, &v, now, "Timeline", "Events 3/3")
	if v.page.expanded {
		t.Fatal("removed receipt replaced inside an expanded group")
	}
	keys("7", "end", "up", "enter")
	checkCoverageLayout(t, &v, now, "No matching events on this page.", "Gaps 2")
	if v.Selected(now) != "" || strings.Contains(strings.Join(v.Lines(80, 24, now), "\n"), "Reporting") {
		t.Fatal("empty v1 timeline leaked another selection or source counts")
	}
	keys("x", "end")
	if v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("last receipt")
	}
	keys("home")
	if v.Selected(now) != f.Events[1].EventRef {
		t.Fatal("first receipt")
	}
}

func TestTriageTimelineReceiptWindow(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	for _, k := range []string{"i", "end", "enter", "esc", "w"} {
		v.Key(k, now)
	}
	checkCoverageLayout(t, &v, now, "Selection hidden", "Window 1m", "Events 3/4", "Deferred 1")
	if v.Selected(now) != "" || strings.Contains(strings.Join(v.Lines(120, 40, now), "\n"), f.Events[3].ReceivedAt) {
		t.Fatal("cutoff receipt remained visible")
	}
	for _, k := range []string{"f", "esc", "w", "r"} {
		v.Key(k, now)
	}
	checkCoverageLayout(t, &v, now, "Events 1/4", "Gaps 1", "Deferred 1", ">    1 "+f.Events[3].ReceivedAt)
	v.Key("enter", now)
	checkCoverageLayout(t, &v, now, "Group 1 | L4 | high | Events 1", ">    1 "+f.Events[3].ReceivedAt)
	v.Key("esc", now)
	v.Key("x", now)
	checkCoverageLayout(t, &v, now, ">    4 "+f.Events[3].ReceivedAt)
	if v.Selected(now) != f.Events[3].EventRef {
		t.Fatal("position changes lost the selected receipt")
	}
}

func TestTriageTimelineInvalidation(t *testing.T) {
	for _, reason := range []string{"expiry", "rollback", "replay", "revocation", "malformed hidden severity"} {
		t.Run(reason, func(t *testing.T) {
			f := coverageFixture(t)
			now := time.Unix(f.At, 0)
			var v TriageView
			loadCoverage(t, &v, f, now)
			v.Key("i", now)
			v.Key("t", now)
			v.Key("end", now)
			switch reason {
			case "expiry":
				v.Lines(1, 1, time.Unix(f.Until, 0))
			case "rollback":
				v.Key("k", now.Add(-time.Nanosecond))
			case "revocation":
				v.Invalidate()
			default:
				if reason != "replay" {
					f.Revision++
					f.Events[1].Severity = "high\x1b[2J"
				}
				raw := triageBytes(t, f)
				if v.ReplaceCoverage(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now) != ErrTriage {
					t.Fatal("invalid replacement accepted")
				}
			}
			v.Key("i", now)
			if v.Selected(now) != "" || v.page.ordered != nil || len(v.Lines(80, 24, now)) != 1 {
				t.Fatal("retained invalid timeline")
			}
		})
	}
}

func TestTriageTimelineFullPage(t *testing.T) {
	for _, grouped := range []bool{false, true} {
		f := keyboardTriage()
		setFullCoverage(&f)
		e := f.Events[0]
		e.Layer, e.Severity, e.Receipt = "not_applicable", "partial/informational", "stale"
		f.Events = nil
		for i := 1; i <= triageMaxEvents; i++ {
			e.EventRef = fmt.Sprintf("%064x", i)
			if !grouped {
				e.Bucket = e.EventRef
			}
			f.Events = append(f.Events, e)
		}
		now := time.Unix(f.At+1, 0)
		var v TriageView
		loadCoverage(t, &v, f, now)
		for _, key := range []string{"i", "u", "r", "end", "j"} {
			v.Key(key, now)
		}
		checkCoverageLayout(t, &v, now, "Events 1024/1024", "Reporting 512/512", "> 1024 "+e.ReceivedAt, e.Layer, e.Severity)
		if v.Selected(now) != e.EventRef {
			t.Fatal("timeline lost last position")
		}
		v.Key("enter", now)
		if grouped {
			checkCoverageLayout(t, &v, now, "Group 1 |", "> 1024")
		} else {
			checkCoverageLayout(t, &v, now, "Group 1024 |", ">    1")
		}
	}
}

func TestTimelineStaleNavigationPreservesScope(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	f.Events[1].Receipt = "stale"
	f.Events[2].Severity = "stale/critical"
	var v TriageView
	loadCoverage(t, &v, f, now)
	step := func(key string, index int) {
		t.Helper()
		v.Key(key, now)
		expected := ""
		if index >= 0 {
			expected = f.Events[index].EventRef
		}
		if v.Selected(now) != expected {
			t.Fatalf("unexpected focus after %q, wanted position %d", key, index)
		}
	}
	step("i", 0)
	step("[", 0)
	step("]", 1)
	step("]", 3)
	step("]", 3)
	step("[", 1)
	step("t", -1)
	step("]", 3)
	step("[", 3)
	checkCoverageLayout(t, &v, now, "Prev/Next stale", "Events 3/4", "Gaps 1", "Stale receipts 1")
	step("7", -1)
	step("]", -1)
	step("[", -1)
	step("x", 3)
	step("o", 3)
	step("[", 3)
	step("esc", 3)
	step("[", 1)
	step("enter", 1)
	step("esc", 1)
	v.Key("]", time.Unix(f.Until, 0))
	if v.Selected(time.Unix(f.Until, 0)) != "" || v.page.ordered != nil {
		t.Fatal("jump retained a revoked timeline")
	}
}

func TestTimelinePagingUsesVisibleReceipts(t *testing.T) {
	f := keyboardTriage()
	setFullCoverage(&f)
	e := f.Events[0]
	f.Events = nil
	for i := 1; i <= 128; i++ {
		e.EventRef = fmt.Sprintf("%064x", i)
		if i%2 == 0 {
			e.Receipt = "stale"
		} else {
			e.Receipt = "present"
		}
		f.Events = append(f.Events, e)
	}
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	step := func(key string, n int) {
		t.Helper()
		v.Key(key, now)
		id := ""
		if n >= 0 {
			id = f.Events[n].EventRef
		}
		if v.Selected(now) != id {
			t.Fatal("unexpected focus", key, n)
		}
	}
	step("i", 0)
	step("pgdown", 0)
	rows := func(width, height int) int {
		lines := v.Lines(width, height, now)
		n := 0
		for _, l := range lines {
			if strings.Contains(l, e.ReceivedAt) {
				n++
			}
		}
		if n == 0 || !strings.Contains(strings.Join(lines, "\n"), "PgUp/PgDn") {
			t.Fatal("no visible page", width)
		}
		return n
	}
	narrow := rows(80, 24)
	step("pgdown", narrow)
	wide := rows(120, 32)
	if wide <= narrow {
		t.Fatal("did not adjust for row height")
	}
	step("pgdown", narrow+wide)
	step("pgup", narrow)
	step("pgup", 0)
	step("end", 127)
	step("pgdown", 127)
	v.Lines(79, 24, now)
	step("pgup", 127)
	step("home", 0)
	step("r", -1)
	step("pgdown", -1)
	rows(80, 24)
	step("pgdown", 1)
	filtered := rows(80, 24)
	step("pgdown", 1+2*filtered)
	end := time.Unix(f.Until, 0)
	v.Key("pgup", end)
	if v.Selected(end) != "" || v.page.timelineRows != 0 {
		t.Fatal("expired page retained")
	}
}

func TestTimelineDetailWalkFollowsFilteredReceipts(t *testing.T) {
	f := keyboardTriage()
	now := time.Unix(f.At, 0)
	var v TriageView
	loadKeyboardTriage(t, &v, f, now)
	expect := func(n int, keys ...string) {
		t.Helper()
		for _, k := range keys {
			v.Key(k, now)
		}
		if v.Selected(now) != f.Events[n].EventRef || !v.page.expanded || !v.page.timeline {
			t.Fatal("lost receipt", n, keys)
		}
	}
	expect(0, "t", "i", "home", "enter", "b")
	expect(2, "n")
	expect(5, "n", "n")
	checkCoverageLayout(t, &v, now, "Timeline receipt 3 of 3", "b Previous", "n Next")
	expect(2, "b")
	expect(0, "up")
	expect(2, "down")
	expect(2, "g", "n", "esc")
	v.Key("7", now)
	v.Key("n", now)
	if v.Selected(now) != "" {
		t.Fatal("replaced hidden receipt")
	}
	expect(2, "x")
	expect(5, "n")
	v.Key("esc", now)
	if v.page.expanded || !v.page.timeline || v.Selected(now) != f.Events[5].EventRef {
		t.Fatal("return lost focus")
	}
	v.Key("enter", now)
	v.Key("n", time.Unix(f.Until, 0))
	if v.page.frame.Revision != 0 {
		t.Fatal("kept expired receipt")
	}
}

func TestTimelineContextTracksOnlyVisibleReceipts(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	keys := func(keys ...string) {
		for _, k := range keys {
			v.Key(k, now)
		}
	}
	keys("i", "home", "enter", "c")
	checkCoverageLayout(t, &v, now, "Observation and context | Group 1", "Receipts 2 | Stale 1", "Inside 0 | Tied at either endpoint 2")
	keys("n")
	checkCoverageLayout(t, &v, now, "Group 2 | Event 1", "unavailable", "Receipts 1 | Stale 0", "Inside 0 | Tied at either endpoint 2")
	keys("4")
	checkCoverageLayout(t, &v, now, "Selection hidden")
	if v.Selected(now) != "" || strings.Contains(strings.Join(v.Lines(80, 24, now), " "), "Other visible groups") {
		t.Fatal("hidden context disclosed")
	}
	keys("x", "b", "4")
	checkCoverageLayout(t, &v, now, "Receipts 2 | Stale 1", "Inside 0 | Tied at either endpoint 0")
	keys("x", "esc")
	checkCoverageLayout(t, &v, now, "Timeline receipt 1 of 4", "c Context")
	keys("c")
	f.Events[1].ReceivedAt = "2026-01-01T00:00:00.999999999Z"
	f.Revision++
	loadCoverage(t, &v, f, now)
	checkCoverageLayout(t, &v, now, "Group 1 | Event 1", "Inside 1 | Tied at either endpoint 1")
	for _, s := range []string{f.Scope, f.Selection, f.Events[0].EventRef, f.Events[0].Bucket} {
		if strings.Contains(strings.Join(v.Lines(120, 40, now), " "), s) {
			t.Fatal("identifier exposed")
		}
	}
	f.Events = f.Events[1:]
	f.Revision++
	loadCoverage(t, &v, f, now)
	if v.page.mode != showEvents || v.page.expanded {
		t.Fatal("replaced receipt silently rebound context")
	}
	keys("enter", "c")
	checkCoverageLayout(t, &v, now, "Observation and context")
	checkCoverageLayout(t, &v, time.Unix(f.Until, 0), "Fleet triage unavailable")
}

func TestTimelineContextMovesWithinFilteredGroup(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	keys := func(keys ...string) {
		for _, key := range keys {
			v.Key(key, now)
		}
	}
	keys("i", "home", "enter", "c", "down", "j")
	checkCoverageLayout(t, &v, now, "Up/Down Newer/older in group", "Group 1 | Event 2", "Selected receipt (UTC) "+f.Events[3].ReceivedAt)
	if v.Selected(now) != f.Events[3].EventRef {
		t.Fatal("crossed group at edge")
	}
	keys("w", "up")
	checkCoverageLayout(t, &v, now, "Selection hidden")
	if v.Selected(now) != "" {
		t.Fatal("selected hidden receipt")
	}
	keys("x", "k", "up")
	checkCoverageLayout(t, &v, now, "Group 1 | Event 1", "Selected receipt (UTC) "+f.Events[0].ReceivedAt)
	keys("n", "down")
	checkCoverageLayout(t, &v, now, "Group 2 | Event 1")
	keys("b")
	f.Events[3].ReceivedAt = "2026-01-01T00:00:01.000000001Z"
	f.Revision++
	loadCoverage(t, &v, f, now)
	keys("down")
	if v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("moved to a newer receipt with Down")
	}
	keys("up")
	checkCoverageLayout(t, &v, now, "Selected receipt (UTC) "+f.Events[3].ReceivedAt)
	keys("down")
	f.Events[3].ReceivedAt = f.Events[0].ReceivedAt
	f.Revision++
	loadCoverage(t, &v, f, now)
	keys("j")
	if v.Selected(now) != f.Events[3].EventRef {
		t.Fatal("lost order on tie")
	}
	keys("esc", "esc")
	checkCoverageLayout(t, &v, now, "Timeline")
}

func TestTimelineContextEdgesAndPeak(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	keys := func(sequence ...string) {
		for _, key := range sequence {
			v.Key(key, now)
		}
	}
	loadCoverage(t, &v, f, now)
	keys("enter", "c", "end")
	checkCoverageLayout(t, &v, now, "Instants 2 | Peak 1", "Home/End Edges", "Group 1 | Event 2")
	keys("w", "home", "end")
	if v.Selected(now) != "" {
		t.Fatal("moved from hidden focus")
	}
	keys("x", "home")
	if v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("failed to return to newest receipt")
	}
	keys("w", "end")
	checkCoverageLayout(t, &v, now, "Instants 1 | Peak 1", "Group 1 | Event 1")
	keys("x")
	f.Events[3].ReceivedAt = f.Events[0].ReceivedAt
	f.Revision++
	loadCoverage(t, &v, f, now)
	keys("end")
	checkCoverageLayout(t, &v, now, "Instants 1 | Peak 2", "Group 1 | Event 2")
	keys("esc", "esc", "i", "home", "enter", "c", "end", "home")
	checkCoverageLayout(t, &v, now, "Instants 1 | Peak 2", "Group 1 | Event 1")
	keys("end")
	if v.Selected(now) != f.Events[3].EventRef {
		t.Fatal("group edge changed on tie")
	}
}
