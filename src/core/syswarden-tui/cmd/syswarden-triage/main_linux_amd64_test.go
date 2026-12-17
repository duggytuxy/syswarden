package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"syswarden-tui/pkg/investigation"
)

const fixture = "../../../syswarden-core/alertview/testdata/triage.json"

// Pin the actual output of TestTriageSignedPage independently of the decoder.
func sample(t *testing.T) ([]byte, grant) {
	t.Helper()
	page, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return page, grant{"syswarden.triage-grant.v1", strings.Repeat("a", 64),
		"554d476b10bfc68da91825b654c27dc353e85bc6f501f1193ebde10dc1ca92f0", 7,
		"17fa82f931aa66f6300cd175da1b480f40c71bf39f203df3ac94447adb7bbb48"}
}

func privateFile(t *testing.T, data []byte) *os.File {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err = root.WriteFile("input", data, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := root.Open("input")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file
}

func delivery(t *testing.T) (viewer, *os.File) {
	t.Helper()
	data, g := sample(t)
	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	return viewer{privateFile(t, data), privateFile(t, raw), func() time.Time { return time.Unix(1767225603, 0) }}, out
}

func output(t *testing.T, f *os.File) string {
	t.Helper()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestTriageSamePage(t *testing.T) {
	raw, g := sample(t)
	var v investigation.TriageView
	now := time.Unix(1767225603, 0)
	sum, err := hex.DecodeString(g.SHA256)
	if err != nil || v.Replace(raw, [32]byte(sum), g.Scope, g.Selection, g.Revision, now) != nil {
		t.Fatal("shared page rejected")
	}
	for _, limited := range []bool{false, true} {
		args := []string{"--trusted-fd=3"}
		counts := "Events 4/4 | Groups 3/3"
		if limited {
			args = append(args, "--l4-l7")
			v.Key("t", now)
			counts = "Events 3/4 | Groups 2/3"
		}
		view, out := delivery(t)
		if !view.run(args, out) {
			t.Fatal("valid delivery refused")
		}
		got := output(t, out)
		if !strings.Contains(got, counts) || !strings.Contains(got, "Peers 2 | Gaps 1") || strings.Contains(got, "L2") == limited ||
			!strings.Contains(got, "partial/critical") || !strings.Contains(got, "Event 2 | 2025-12-31T23:59:02Z | stale") ||
			strings.Contains(got, g.Scope) || strings.Contains(got, v.Selected(now)) {
			t.Fatal("unexpected disclosure or counts")
		}
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}} {
			lines := v.Lines(size[0], size[1], now)
			if len(lines) < 6 || !strings.HasPrefix(got, strings.Join(lines[:5], "\n")+"\n") {
				t.Fatal("standalone and TUI headers differ")
			}
		}
		v.Key("enter", now)
		v.Key("down", now)
		if v.Selected(now) != "63463540f1cdd015c0c58acabbd00e851639b0888ad9d125501c7e554f719d22" {
			t.Fatal("wrong expanded event")
		}
		v.Key("up", now)
		v.Key("esc", now)
	}
}

func TestTriageNoUnauthorizedOutput(t *testing.T) {
	data, g := sample(t)
	auth, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	for label, edit := range map[string]func(*testing.T, *viewer){
		"no grant": func(_ *testing.T, v *viewer) { v.trust = nil },
		"wrong mode": func(t *testing.T, v *viewer) {
			if err := v.trust.Chmod(0200); err != nil {
				t.Fatal(err)
			}
		},
		"altered grant": func(t *testing.T, v *viewer) {
			v.trust = privateFile(t, bytes.Replace(auth, []byte(g.SHA256), []byte(g.Scope), 1))
		},
		"appended": func(t *testing.T, v *viewer) { v.trust = privateFile(t, append(bytes.Clone(auth), '\n')) },
		"bad input": func(t *testing.T, v *viewer) {
			v.page = privateFile(t, bytes.Replace(data, []byte("high"), []byte("low"), 1))
		},
		"oversized": func(t *testing.T, v *viewer) { v.page = privateFile(t, make([]byte, 512<<10+1)) },
		"alias":     func(_ *testing.T, v *viewer) { v.trust = v.page },
		"offset": func(t *testing.T, v *viewer) {
			if _, err := v.page.Seek(1, io.SeekStart); err != nil {
				t.Fatal(err)
			}
		},
		"expired": func(_ *testing.T, v *viewer) { v.now = func() time.Time { return time.Unix(1767225642, 0) } },
		"expiry during read": func(_ *testing.T, v *viewer) {
			i := int64(1767225640)
			v.now = func() time.Time { i++; return time.Unix(i, 0) }
		},
		"rollback": func(_ *testing.T, v *viewer) {
			i := int64(3)
			v.now = func() time.Time { i--; return time.Unix(1767225603, i) }
		},
		"changed inode metadata": func(t *testing.T, v *viewer) {
			v.now = func() time.Time {
				if err := v.page.Chmod(0400); err != nil {
					t.Fatal(err)
				}
				return time.Unix(1767225603, 0)
			}
		},
	} {
		t.Run(label, func(t *testing.T) {
			view, out := delivery(t)
			edit(t, &view)
			if view.run([]string{"--trusted-fd=3"}, out) || output(t, out) != "" {
				t.Fatal("unauthorized output")
			}
		})
	}
}

func TestTriageCommandBoundary(t *testing.T) {
	v, out := delivery(t)
	for _, args := range [][]string{nil, {"--trusted-fd=4"}, {"--trusted-fd=3", "--all"}, {"--trusted-fd=3", "--l4-l7", "extra"}} {
		if v.run(args, out) || output(t, out) != "" {
			t.Fatal("unsupported arguments accepted")
		}
	}
	if _, err := out.WriteString("preserve"); err != nil {
		t.Fatal(err)
	}
	if v.run([]string{"--trusted-fd=3"}, out) || output(t, out) != "preserve" {
		t.Fatal("wrote to nonempty output")
	}
}

func TestTriageOutputChanges(t *testing.T) {
	for _, name := range []string{"offset", "second check", "linked"} {
		t.Run(name, func(t *testing.T) {
			v, out := delivery(t)
			switch name {
			case "offset":
				if _, err := out.Seek(8, io.SeekStart); err != nil {
					t.Fatal(err)
				}
			case "second check":
				v.now = func() time.Time {
					if err := out.Chmod(0400); err != nil {
						t.Fatal(err)
					}
					return time.Unix(1767225603, 0)
				}
			case "linked":
				if err := os.Link(out.Name(), out.Name()+".alias"); err != nil {
					t.Fatal(err)
				}
			}
			if v.run([]string{"--trusted-fd=3"}, out) || output(t, out) != "" {
				t.Fatal("unsafe output accepted")
			}
		})
	}
}
