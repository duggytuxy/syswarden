package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"syswarden-tui/pkg/investigation"
)

type grant = investigation.TriageGrant

const fixtures = "../../../syswarden-core/alertview/testdata/"

// Pin the actual output of TestTriageSignedPage independently of the decoder.
func sample(t *testing.T) ([]byte, grant) {
	t.Helper()
	page, err := os.ReadFile(fixtures + "triage.json")
	if err != nil {
		t.Fatal(err)
	}
	return checkedSample(t, page, "syswarden.triage-grant.v1", "17fa82f931aa66f6300cd175da1b480f40c71bf39f203df3ac94447adb7bbb48")
}

func coverageSample(t *testing.T) ([]byte, grant) {
	t.Helper()
	page, err := os.ReadFile(fixtures + "triage-coverage.json")
	if err != nil {
		t.Fatal(err)
	}
	return checkedSample(t, page, "syswarden.triage-grant.v2", "7de7e11b60cf98079e4b47207b7d8d2f447f2534e681c9218c538aadcd6cd9b2")
}

func checkedSample(t *testing.T, page []byte, schema, digest string) ([]byte, grant) {
	t.Helper()
	sum := sha256.Sum256(page)
	if hex.EncodeToString(sum[:]) != digest {
		t.Fatal("unexpected synthetic fleet page")
	}
	return page, grant{Schema: schema, Scope: strings.Repeat("a", 64),
		Selection: "554d476b10bfc68da91825b654c27dc353e85bc6f501f1193ebde10dc1ca92f0", Revision: 7, SHA256: digest}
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
	return pageDelivery(t, data, g)
}

func pageDelivery(t *testing.T, data []byte, g grant) (viewer, *os.File) {
	t.Helper()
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

func TestTriageCoverageSamePage(t *testing.T) {
	data, g := coverageSample(t)
	opaque := regexp.MustCompile(`[[:xdigit:]]{64}`)
	for _, limited := range []bool{false, true} {
		args := []string{"--trusted-fd=3", "--coverage"}
		counts := "Events 4/4 | Groups 3/3"
		if limited {
			args = append(args, "--l4-l7")
			counts = "Events 3/4 | Groups 2/3"
		}
		v, out := pageDelivery(t, data, g)
		want, err := investigation.CoverageTriageText(data, sha256.Sum256(data), g.Scope, g.Selection, g.Revision, v.now(), limited)
		if err != nil || !v.run(args, out) {
			t.Fatal("valid coverage delivery refused")
		}
		got := output(t, out)
		if got != want || !strings.Contains(got, counts) || strings.Contains(got, "L2") == limited ||
			!strings.Contains(got, "Historical coverage by peer | eBPF: reduced coverage") ||
			!strings.Contains(got, "Missing 1 | Not requested 0 | Deferred 1") ||
			opaque.MatchString(got) || strings.Contains(got, "syswarden.") {
			t.Fatal("unexpected coverage report or private identifier disclosure")
		}
	}
}

func TestTriageNoUnauthorizedOutput(t *testing.T) {
	data, g := sample(t)
	testNoUnauthorizedOutput(t, data, g, []string{"--trusted-fd=3"}, 1767225603, 1767225642)
}

func TestTriageCoverageNoUnauthorizedOutput(t *testing.T) {
	data, g := coverageSample(t)
	testNoUnauthorizedOutput(t, data, g, []string{"--trusted-fd=3", "--coverage"}, 1767225603, 1767225642)
}

func TestTriageCoverageInvalidPage(t *testing.T) {
	data, g := coverageSample(t)
	// A matching digest cannot authorize inconsistent peer counts.
	data = bytes.Replace(data, []byte(`"Missing":1`), []byte(`"Missing":2`), 1)
	sum := sha256.Sum256(data)
	g.SHA256 = hex.EncodeToString(sum[:])
	v, out := pageDelivery(t, data, g)
	if v.run([]string{"--trusted-fd=3", "--coverage", "--l4-l7"}, out) || output(t, out) != "" {
		t.Fatal("invalid coverage data reached the output")
	}
}

func testNoUnauthorizedOutput(t *testing.T, data []byte, g grant, args []string, now, until int64) {
	t.Helper()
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
		"uppercase digest": func(t *testing.T, v *viewer) {
			v.trust = privateFile(t, bytes.Replace(auth, []byte(g.SHA256), []byte(strings.ToUpper(g.SHA256)), 1))
		},
		"wrong scope": func(t *testing.T, v *viewer) {
			v.trust = privateFile(t, bytes.Replace(auth, []byte(g.Scope), []byte(g.Selection), 1))
		},
		"wrong selection": func(t *testing.T, v *viewer) {
			v.trust = privateFile(t, bytes.Replace(auth, []byte(g.Selection), []byte(g.Scope), 1))
		},
		"wrong revision": func(t *testing.T, v *viewer) {
			v.trust = privateFile(t, bytes.Replace(auth, []byte(`"Revision":7`), []byte(`"Revision":8`), 1))
		},
		"appended": func(t *testing.T, v *viewer) { v.trust = privateFile(t, append(bytes.Clone(auth), '\n')) },
		"bad input": func(t *testing.T, v *viewer) {
			before, after := "high", "low"
			if g.Schema == "syswarden.integrity-page-grant.v1" {
				before, after = "unknown", "deb"
			}
			modified := bytes.Replace(data, []byte(before), []byte(after), 1)
			if bytes.Equal(data, modified) {
				t.Fatal("fixture did not exercise a changed observation")
			}
			v.page = privateFile(t, modified)
		},
		"oversized": func(t *testing.T, v *viewer) { v.page = privateFile(t, make([]byte, 512<<10+1)) },
		"alias":     func(_ *testing.T, v *viewer) { v.trust = v.page },
		"offset": func(t *testing.T, v *viewer) {
			if _, err := v.page.Seek(1, io.SeekStart); err != nil {
				t.Fatal(err)
			}
		},
		"expired": func(_ *testing.T, v *viewer) { v.now = func() time.Time { return time.Unix(until, 0) } },
		"expiry during read": func(_ *testing.T, v *viewer) {
			i := until - 2
			v.now = func() time.Time { i++; return time.Unix(i, 0) }
		},
		"rollback": func(_ *testing.T, v *viewer) {
			i := int64(3)
			v.now = func() time.Time { i--; return time.Unix(now, i) }
		},
		"changed inode metadata": func(t *testing.T, v *viewer) {
			v.now = func() time.Time {
				if err := v.page.Chmod(0400); err != nil {
					t.Fatal(err)
				}
				return time.Unix(now, 0)
			}
		},
	} {
		t.Run(label, func(t *testing.T) {
			view, out := pageDelivery(t, data, g)
			view.now = func() time.Time { return time.Unix(now, 0) }
			edit(t, &view)
			if view.run(args, out) || output(t, out) != "" {
				t.Fatal("unauthorized output")
			}
		})
	}
}

func TestTriageCoverageVersionBoundary(t *testing.T) {
	v1, g1 := sample(t)
	v2, g2 := coverageSample(t)
	// Keep the exact digest for each page even when swapping grant schemas.
	legacyGrant, coverageGrant := g2, g1
	legacyGrant.Schema, coverageGrant.Schema = g1.Schema, g2.Schema
	legacy := []string{"--trusted-fd=3"}
	coverage := []string{"--trusted-fd=3", "--coverage"}
	for _, tc := range []struct {
		name string
		page []byte
		g    grant
		args []string
	}{
		{"legacy pair with coverage", v1, g1, coverage},
		{"coverage pair without flag", v2, g2, legacy},
		{"legacy page with coverage grant", v1, coverageGrant, coverage},
		{"coverage page with legacy grant", v2, legacyGrant, legacy},
		{"legacy mode with coverage grant", v1, coverageGrant, legacy},
		{"coverage mode with legacy grant", v2, legacyGrant, coverage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, out := pageDelivery(t, tc.page, tc.g)
			if v.run(tc.args, out) || output(t, out) != "" {
				t.Fatal("mixed versions accepted")
			}
		})
	}
}

func TestTriageCoverageCommandBoundary(t *testing.T) {
	data, g := coverageSample(t)
	v, out := pageDelivery(t, data, g)
	for _, args := range [][]string{
		{"--coverage"},
		{"--coverage", "--trusted-fd=3"},
		{"--trusted-fd=4", "--coverage"},
		{"--trusted-fd=3", "--l4-l7", "--coverage"},
		{"--trusted-fd=3", "--coverage=true"},
		{"--trusted-fd=3", "--coverage", "--coverage"},
		{"--trusted-fd=3", "--coverage", "--all"},
		{"--trusted-fd=3", "--coverage", "--l4-l7", "extra"},
	} {
		if v.run(args, out) || output(t, out) != "" {
			t.Fatal("unsupported coverage arguments accepted")
		}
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
	data, g := sample(t)
	testOutputChanges(t, data, g, []string{"--trusted-fd=3"})
}

func TestTriageCoverageOutputChanges(t *testing.T) {
	data, g := coverageSample(t)
	testOutputChanges(t, data, g, []string{"--trusted-fd=3", "--coverage"})
}

func testOutputChanges(t *testing.T, data []byte, g grant, args []string) {
	t.Helper()
	for _, name := range []string{"offset", "second check", "linked"} {
		t.Run(name, func(t *testing.T) {
			v, out := pageDelivery(t, data, g)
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
			if v.run(args, out) || output(t, out) != "" {
				t.Fatal("unsafe output accepted")
			}
		})
	}
}
