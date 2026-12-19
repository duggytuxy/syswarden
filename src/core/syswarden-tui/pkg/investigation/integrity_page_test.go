package investigation

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func loadIntegrityPage(t testing.TB, v *IntegrityView, f integrityFrame, now time.Time) {
	t.Helper()
	raw := integrityBytes(t, f)
	if err := v.Replace(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrityPageKeyboard(t *testing.T) {
	f := fullIntegrityFrame()
	now := time.Unix(f.At, 0)
	var v IntegrityView
	loadIntegrityPage(t, &v, f, now)
	want := f.Review.lines()
	for i := range want {
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}, {79, 24}, {80, 23}, {1, 1}, {0, 0}} {
			lines := v.Lines(size[0], size[1], now)
			if len(lines) > size[1] {
				t.Fatal("height", size)
			}
			for _, line := range lines {
				if len(line) > size[0] || strings.ContainsAny(line, "\x1b\t\r\n") {
					t.Fatal("unsafe or clipped line", size)
				}
			}
			screen := strings.Join(lines, "\n")
			if size[0] < 80 || size[1] < 24 {
				if !strings.HasPrefix("Resize to 80x24", screen) {
					t.Fatal("partial disclosure on resize")
				}
				continue
			}
			if !strings.Contains(screen, "READ ONLY") || strings.Contains(screen, f.Scope) ||
				!strings.Contains(screen, fmt.Sprintf("Line %d/9", i+1)) || strings.Count(screen, "> ") != 1 ||
				!strings.Contains(screen, want[0]) || !strings.Contains(screen, want[1]) {
				t.Fatal("missing full digests or focus, or scope disclosed", size)
			}
			// Undo only continuation indentation and the visible keyboard cursor.
			complete := strings.ReplaceAll(screen, "\n    ", " ")
			if !strings.Contains(complete, "\n> "+want[i]+"\n") ||
				!strings.Contains(strings.ReplaceAll(complete, "> ", "  "), "\n  "+strings.Join(want[:], "\n  ")+"\n") {
				t.Fatal("navigation changed or obscured a line", i, size)
			}
		}
		v.Key("down", now)
	}
	for _, step := range []struct {
		key string
		row int
	}{
		{"j", 9}, {"up", 8}, {"k", 7}, {"home", 1}, {"k", 1}, {"j", 2}, {"end", 9},
		{"apply", 9}, {"delete", 9}, {"rollback", 9}, {"t", 9}, {"enter", 9}, {"esc", 9},
	} {
		v.Key(step.key, now)
		if !slices.Contains(v.Lines(120, 40, now), "> "+want[step.row-1]) {
			t.Fatal("unexpected action or wraparound", step.key)
		}
	}
}

func TestIntegrityPageRefreshFocus(t *testing.T) {
	f := fullIntegrityFrame()
	f.Revision = 7
	now := time.Unix(f.At, 0)
	var v IntegrityView
	loadIntegrityPage(t, &v, f, now)
	v.Key("end", now)
	f.Revision++
	loadIntegrityPage(t, &v, f, now)
	if v.page.focus != 8 {
		t.Fatal("refresh lost focus")
	}
	old := f.Selection
	f.Selection = old[:63] + "b"
	f.Review.SelectionSHA256 = f.Selection
	f.Revision++
	loadIntegrityPage(t, &v, f, now)
	screen := strings.Join(v.Lines(80, 24, now), "\n")
	if strings.Contains(screen, old) || !strings.Contains(screen, f.Selection) || !strings.Contains(screen, "> Incident ") {
		t.Fatal("new selection inherited the previous review")
	}
}

func TestIntegrityPageAccessLoss(t *testing.T) {
	for _, name := range []string{"revocation", "key expiry", "resize expiry", "clock rollback", "delivery rollback",
		"digest", "scope", "selection", "revision", "scope change", "assessment rollback", "replay", "invalid review"} {
		t.Run(name, func(t *testing.T) {
			f := fullIntegrityFrame()
			f.Revision = 7
			now := time.Unix(f.At+1, 0)
			expiry := time.Unix(f.Until, 0)
			var v IntegrityView
			loadIntegrityPage(t, &v, f, now)
			v.Key("end", now)
			switch name {
			case "revocation":
				v.Invalidate()
			case "key expiry", "resize expiry":
				if !strings.Contains(strings.Join(v.Lines(80, 24, expiry.Add(-time.Nanosecond)), "\n"), f.Selection) {
					t.Fatal("expired before exclusive deadline")
				}
				if name == "key expiry" {
					v.Key("up", expiry)
				} else {
					v.Lines(0, 0, expiry)
				}
				now = expiry
			case "clock rollback":
				v.Key("k", now.Add(-time.Nanosecond))
			default:
				next := f
				next.Revision++
				when := now
				switch name {
				case "scope change":
					next.Scope = f.Selection
				case "assessment rollback":
					next.At--
					next.Until--
				case "delivery rollback":
					when = now.Add(-time.Nanosecond)
				case "replay":
					next = f
				case "invalid review":
					next.Review.Missing++
				}
				raw := integrityBytes(t, next)
				hash := sha256.Sum256(raw)
				switch name {
				case "digest":
					hash[0] ^= 1
				case "scope":
					next.Scope = f.Selection
				case "selection":
					next.Selection = f.Scope
				case "revision":
					next.Revision++
				}
				if v.Replace(raw, hash, next.Scope, next.Selection, next.Revision, when) != ErrFrame {
					t.Fatal("accepted invalid delivery")
				}
			}
			if v.page != (integrityPage{}) {
				t.Fatal("retained a private review")
			}
			v.Key("home", now)
			lines := v.Lines(80, 24, now)
			if len(lines) != 1 || !strings.Contains(lines[0], "unavailable") {
				t.Fatal("disclosed a previous review")
			}
			// A fresh time interval cannot authorize an old revision.
			f.At, f.Until = now.Unix(), now.Unix()+60
			raw := integrityBytes(t, f)
			if v.Replace(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now) != ErrFrame {
				t.Fatal("reset delivery ordering after access loss")
			}
			f.Revision++
			loadIntegrityPage(t, &v, f, now)
		})
	}
}

// Benchmark only local keyboard movement and rendering after authorization.
func BenchmarkIntegrityNavigation(b *testing.B) {
	f := fullIntegrityFrame()
	now := time.Unix(f.At, 0)
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}} {
		b.Run(fmt.Sprintf("%dx%d", size[0], size[1]), func(b *testing.B) {
			var v IntegrityView
			loadIntegrityPage(b, &v, f, now)
			keys := []string{"down", "j", "end", "up", "k", "home"}
			var samples [4000]time.Duration
			n := 0
			for b.Loop() {
				start := time.Now()
				v.Key(keys[n%len(keys)], now)
				lines := v.Lines(size[0], size[1], now)
				samples[n%len(samples)] = time.Since(start)
				if len(lines) < 9 || len(lines) > size[1] {
					b.Fatal("invalid layout")
				}
				n++
			}
			durations := samples[:min(n, len(samples))]
			slices.Sort(durations)
			b.ReportMetric(float64(durations[(len(durations)*95-1)/100].Nanoseconds())/1000, "us/p95")
		})
	}
}
