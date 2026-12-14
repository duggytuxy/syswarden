package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func example(t testing.TB) frame {
	t.Helper()
	data, err := os.ReadFile("../../../../../testdata/contracts/v5-investigation.json")
	if err != nil {
		t.Fatal(err)
	}
	var f frame
	if err = json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(f)
	if err != nil || !bytes.Equal(append(encoded, '\n'), data) {
		t.Fatal("wire encoding changed")
	}
	return f
}

func update(t testing.TB, v *View, f frame) {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Replace(b, sha256.Sum256(b), f.Scope, time.Unix(f.At, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestReadOnlyInvestigation(t *testing.T) {
	f := example(t)
	now := time.Unix(f.At, 0)
	var v View
	update(t, &v, f)
	if !strings.Contains(v.Render(80, 24, now), "reachable") {
		t.Fatal("missing peer")
	}
	second := row{Cluster: "lab", Reason: "disconnected", Collected: f.At, Node: "history", Epoch: "first", Report: "stale", Cached: true, Reachability: "unknown", Clock: "unknown",
		Incident: "incident", Action: "action", Attempt: "attempt", History: "partial", Head: strings.Repeat("b", 64), EffectUntil: f.At + 10}
	f.Rows = append(f.Rows, second)
	f.Revision++
	update(t, &v, f)
	v.Key("j")
	v.Key("enter")
	screen := v.Render(80, 24, now)
	for _, want := range []string{"READ ONLY", "stale/cache", "Node: history", "History: partial", "Incident: incident", "Current enforcement: unverified", "HA role: unknown"} {
		if !strings.Contains(screen, want) {
			t.Fatal("missing", want)
		}
	}
	for _, key := range []string{"apply", "rollback", "enter", "up", "delete"} {
		v.Key(key)
		if v.Render(80, 24, now) != screen {
			t.Fatal("unexpected response action or focus change")
		}
	}
	f.Rows[0], f.Rows[1] = f.Rows[1], f.Rows[0]
	f.Revision++
	update(t, &v, f)
	if s := v.Render(120, 40, now.Add(11*time.Second)); !strings.Contains(s, "Deadline elapsed") || !strings.Contains(s, "Node: history") {
		t.Fatal("lost selection or deadline")
	}
	v.Key("esc")
	if !strings.Contains(v.Render(80, 24, now.Add(11*time.Second)), "> history") {
		t.Fatal("back lost focus")
	}
	v.Key("enter")
	f.Rows[0].Epoch = "new"
	f.Revision++
	f.At += 11
	update(t, &v, f)
	if v.detail {
		t.Fatal("detail silently rebound to a replacement")
	}
}

func TestPauseAndAuthorityLoss(t *testing.T) {
	f := example(t)
	now := time.Unix(f.At, 0)
	var v View
	update(t, &v, f)
	v.Key("p")
	if !v.Paused() || !strings.Contains(v.Render(80, 24, now), "stale") {
		t.Fatal("paused data is not current")
	}
	v.Key("p")
	if v.Paused() || strings.Contains(v.Render(80, 24, now), "reachable") {
		t.Fatal("resume promoted an old observation")
	}
	f.Revision++
	update(t, &v, f)
	if !strings.Contains(v.Render(80, 24, now), "reachable") {
		t.Fatal("authorized refresh failed")
	}
	if s := v.Render(80, 24, now.Add(30*time.Second)); !strings.Contains(s, "stale") || strings.Contains(s, "reachable") {
		t.Fatal("clock did not expire report")
	}
	v.Render(80, 24, now)
	if len(v.snapshot.Rows) != 0 {
		t.Fatal("clock rollback retained data")
	}
	v.Invalidate()
	if !strings.Contains(v.Render(80, 24, now), "unavailable") {
		t.Fatal("stale authorization retained")
	}
}

func TestInvestigationRejectsSubstitution(t *testing.T) {
	for _, name := range []string{"unknown", "duplicate", "trailing", "scope", "same revision", "tampered", "injection", "wrong clock", "fabricated availability", "oversized"} {
		t.Run(name, func(t *testing.T) {
			f := example(t)
			var v View
			update(t, &v, f)
			v.Key("p")
			scope := f.Scope
			f.Revision++
			switch name {
			case "scope":
				f.Scope = strings.Repeat("b", 64)
			case "same revision":
				f.Revision--
			case "injection":
				f.Rows[0].Node = "bad\x1b[2J"
			case "wrong clock":
				f.Rows[0].Clock = "ok\nfake"
			case "fabricated availability":
				f.Rows[0].Report = "unavailable"
			case "oversized":
				f.Rows = make([]row, maxPeers+1)
			}
			b, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "unknown":
				b = append([]byte("{\"Extra\":true,"), b[1:]...)
			case "duplicate":
				b = append([]byte("{\"Revision\":2,"), b[1:]...)
			case "trailing":
				b = append(b, ' ')
			}
			h := sha256.Sum256(b)
			if name == "tampered" {
				h[0] ^= 1
			}
			if v.Replace(b, h, scope, time.Unix(f.At, 0)) == nil || len(v.snapshot.Rows) != 0 {
				t.Fatal("untrusted data retained")
			}
		})
	}
}

func populated(t testing.TB) *View {
	f := example(t)
	f.Rows[0].Cluster = strings.Repeat("z", 128)
	for i := 1; i < 500; i++ {
		r := f.Rows[0]
		r.Node = fmt.Sprintf("node-%d-%s", i, strings.Repeat("v", 112))
		r.Epoch = strings.Repeat("e", 128)
		r.EffectUntil = f.At + 60
		r.Incident = strings.Repeat("i", 128)
		r.Action = strings.Repeat("a", 128)
		r.Attempt = strings.Repeat("v", 128)
		r.Head = strings.Repeat("d", 64)
		r.History = "rolled_back"
		f.Rows = append(f.Rows, r)
	}
	var v View
	update(t, &v, f)
	return &v
}

func TestInvestigationBoundedLayout(t *testing.T) {
	v := populated(t)
	now := time.Unix(v.last, 0)
	for range 500 {
		v.Key("down")
	}
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}, {49, 12}, {2, 2}} {
		for _, key := range []string{"esc", "enter"} {
			v.Key(key)
			s := v.Render(size[0], size[1], now)
			lines := strings.Split(s, "\n")
			if len(lines) > size[1] {
				t.Fatal("height", len(lines))
			}
			for _, line := range lines {
				if len(line) > size[0] || strings.ContainsAny(line, "\x1b\r\t") {
					t.Fatal("width or control", len(line), size)
				}
			}
			if size[0] >= 80 && !strings.Contains(s, "node-499") {
				t.Fatal("lost focus")
			}
		}
	}
}

func BenchmarkInvestigationNavigation(b *testing.B) {
	v := populated(b)
	now := time.Unix(v.last, 0)
	b.ReportAllocs()
	for b.Loop() {
		v.Key("down")
		_ = v.Render(80, 24, now)
		v.Key("up")
	}
}

func TestInvestigationTimeAndRefreshWhilePaused(t *testing.T) {
	f := example(t)
	now := time.Unix(f.At, 0)
	var v View
	update(t, &v, f)
	v.Key("p")
	f.Revision++
	update(t, &v, f)
	if !v.Paused() || strings.Contains(v.Render(80, 24, now), "reachable") {
		t.Fatal("delivery silently resumed the display")
	}
	v.Key("p")
	v.Render(20, 10, now.Add(time.Minute))
	if !strings.Contains(v.Render(80, 24, now), "unavailable") {
		t.Fatal("resize hid clock rollback")
	}
	f.Revision++
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if v.Replace(b, sha256.Sum256(b), f.Scope, now) == nil {
		t.Fatal("clock rollback accepted after invalidation")
	}
	f.At += 61
	f.Rows[0].Until += 61
	f.Rows[0].Collected = f.At
	update(t, &v, f)
	v.Key("p")
	f.Revision++
	f.Rows[0].Epoch = "replaced"
	update(t, &v, f)
	if len(v.snapshot.Rows) != 0 {
		t.Fatal("stale epoch retained under pause")
	}
}
