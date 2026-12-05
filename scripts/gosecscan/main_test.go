package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securego/gosec/v2/report/sarif"
)

func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	files["go.mod"] = "module example.invalid/scanfixture\n\ngo 1.26.10\n"
	for name, data := range files {
		target := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(data), 0600); err != nil { // #nosec G304 -- Fixed synthetic source files are created only inside this test-owned temporary module.
			t.Fatal(err)
		}
	}
	return root
}

func TestCompleteLongPackageAndExternalTests(t *testing.T) {
	t.Setenv("GOWORK", "off")
	files := map[string]string{
		"value.go":           "package fixture\nfunc Value()int{return 1}\n",
		"helper_test.go":     "package fixture\nfunc sharedHelper()int{return 1}\n",
		"value_test.go":      "package fixture\nimport \"testing\"\nfunc TestValue(t *testing.T){if Value()!=sharedHelper(){t.Fatal(\"value\")}}\n",
		"dependent/value.go": "package dependent\nimport fixture \"example.invalid/scanfixture\"\nfunc Value()int{return fixture.Value()}\n",
		"external_test.go":   "package fixture_test\nimport(\"testing\";\"example.invalid/scanfixture/dependent\")\nfunc TestExternal(t *testing.T){if dependent.Value()!=1{t.Fatal(\"value\")}}\n",
	}
	size := 0
	for i := range 240 {
		name := fmt.Sprintf("large_fixture_padding_%04d_shared_symbols_for_scanner_loading_test.go", i)
		files[name] = fmt.Sprintf("package fixture\nfunc helper%d()int{return sharedHelper()}\n", i)
		size += len(name) + 1
	}
	if size <= 16383 {
		t.Fatal("fixture no longer exceeds the original loader chunk bound")
	}
	root := fixture(t, files)
	var logs bytes.Buffer
	result, err := analyze(root, &logs)
	if err != nil {
		t.Fatal(err)
	}
	if result.Stats.NumFiles != 246 || len(result.Issues) != 0 || len(result.Errors) != 0 {
		t.Fatalf("incomplete scan: stats=%+v issues=%v errors=%v", result.Stats, result.Issues, result.Errors)
	}
	for name := range files {
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		want := 1
		if name == "value.go" {
			want = 2
		}
		if got := strings.Count(logs.String(), "Checking file: "+filepath.Join(root, name)+"\n"); got != want {
			t.Fatalf("%s scanned %d times, want %d", name, got, want)
		}
	}
}

func TestRulesAndTestOnlyFindingsRemainEnabled(t *testing.T) {
	t.Setenv("GOWORK", "off")
	root := fixture(t, map[string]string{
		"value.go":     "package fixture\nfunc narrow(value int64)int32{return int32(value)}\n",
		"only_test.go": "package fixture\nimport \"os\"\nfunc fixturePermissions(){os.Chmod(\"/tmp/security-fixture\",0777)}\n",
	})
	result, err := analyze(root, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, finding := range result.Issues {
		seen[finding.RuleID] = true
	}
	for _, rule := range []string{"G115", "G302", "G104"} {
		if !seen[rule] {
			t.Errorf("required AST/SSA/test rule %s was not reported", rule)
		}
	}
}

func TestMalformedSourceCannotProduceReport(t *testing.T) {
	t.Setenv("GOWORK", "off")
	root := fixture(t, map[string]string{"bad.go": "package fixture\nvar broken=undefinedIdentifier\n"})
	output := filepath.Join(t.TempDir(), "report.json")
	if err := run([]string{"-dir", root, "-out", output}, io.Discard); err == nil {
		t.Fatal("malformed package accepted")
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatal("malformed scan created a report", err)
	}
}

func TestDiagnosticsFailClosed(t *testing.T) {
	for _, marker := range []string{"Error building the SSA representation", "Error running analyzer", "Error waiting for analyzers", "Panic when running SSA analyzer", "Rule error:", "panic:"} {
		t.Run(marker, func(t *testing.T) {
			var raw bytes.Buffer
			w := &diagnosticWriter{output: &raw}
			for _, part := range []string{"[gosec] ", marker[:5], marker[5:], " details\n"} {
				if _, err := w.Write([]byte(part)); err != nil {
					t.Fatal(err)
				}
			}
			if w.finish() == nil {
				t.Fatal("partial analysis accepted")
			}
			if raw.String() != "[gosec] "+marker+" details\n" {
				t.Fatal("raw diagnostic changed")
			}
		})
	}
	w := &diagnosticWriter{output: io.Discard}
	_, _ = w.Write(bytes.Repeat([]byte{'x'}, (64<<10)+1))
	if w.finish() == nil {
		t.Fatal("oversized diagnostic accepted")
	}
	w = &diagnosticWriter{output: failingWriter{}}
	_, _ = w.Write([]byte("normal\n"))
	if w.finish() == nil {
		t.Fatal("lost diagnostic accepted")
	}
	w = &diagnosticWriter{output: io.Discard}
	_, _ = w.Write([]byte("[gosec] Checking file: /tmp/value.go\n"))
	if err := w.finish(); err != nil {
		t.Fatal(err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("fixture write failure") }

func TestSuppressionScopeAndGeneratedSources(t *testing.T) {
	t.Setenv("GOWORK", "off")
	root := fixture(t, map[string]string{
		"a/one.go":      "package a\nfunc narrow(v int64) int32 { return int32(v) } // #nosec G115 -- Deliberate suppression fixture.\n",
		"b/one.go":      "package b\nfunc narrow(v int64) int32 { return int32(v) }\n",
		"generated.go":  "// Code generated by the test fixture. DO NOT EDIT.\npackage fixture\nfunc narrow(v int64) int32 { return int32(v) }\n",
		"permission.go": "package fixture\nimport \"os\"\nfunc change(p string) error { return os.Chmod(p, 0777) } // #nosec G304 -- Only the path rule is suppressed.\n",
	})
	result, err := analyze(root, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if result.Stats.NumFound != len(result.Issues) {
		t.Fatal("suppressed library counts leaked into emitted report statistics")
	}
	found := map[string]bool{}
	for _, item := range result.Issues {
		name, err := filepath.Rel(root, item.File)
		if err != nil {
			t.Fatal(err)
		}
		found[name+":"+item.RuleID] = true
	}
	if found["a/one.go:G115"] {
		t.Fatal("qualified exact-rule suppression was ignored")
	}
	for _, key := range []string{"b/one.go:G115", "generated.go:G115", "permission.go:G302"} {
		if !found[key] {
			t.Errorf("required independent finding was hidden: %s", key)
		}
	}
}

func TestReportsPreserveFindingsAndExclusiveOutput(t *testing.T) {
	t.Setenv("GOWORK", "off")
	root := fixture(t, map[string]string{"value.go": "package fixture\nfunc narrow(v int64) int32 {return int32(v)}\n"})
	version, err := exec.Command("go", "list", "-mod=readonly", "-m", "-f", "{{.Version}}", "github.com/securego/gosec/v2").Output()
	if err != nil {
		t.Fatal(err)
	}
	wantVersion := strings.TrimSpace(string(version))
	for _, format := range []string{"json", "sarif"} {
		t.Run(format, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "report."+format)
			args := []string{"-dir", root, "-fmt", format, "-out", output}
			secondary := filepath.Join(t.TempDir(), "additional.sarif")
			if format == "json" {
				args = append(args, "-sarif-out", secondary)
			}
			if err := run(args, io.Discard); err != nil {
				t.Fatal(err)
			}
			if format == "json" {
				sarif, err := os.ReadFile(secondary) // #nosec G304 -- This test reads its own temporary report.
				if err != nil || !json.Valid(sarif) || !bytes.Contains(sarif, []byte("G115")) {
					t.Fatal("the same scan must emit a SARIF report with the fixture finding", err)
				}
			}
			raw, err := os.ReadFile(output) // #nosec G304 -- Read back the report created by this test in its private temporary directory.
			if err != nil {
				t.Fatal(err)
			}
			var document map[string]any
			if err := json.Unmarshal(raw, &document); err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(raw, []byte("G115")) {
				t.Fatal("security finding missing from report")
			}
			if format == "json" {
				if document["GosecVersion"] != wantVersion {
					t.Fatalf("JSON gosec version = %v, want %s", document["GosecVersion"], wantVersion)
				}
				issues, ok := document["Issues"].([]any)
				if !ok || len(issues) == 0 {
					t.Fatal("invalid JSON issue inventory")
				}
				stats, ok := document["Stats"].(map[string]any)
				if !ok || stats["found"] != float64(len(issues)) {
					t.Fatal("report metric mismatch")
				}
			} else {
				var report sarif.Report
				if err := json.Unmarshal(raw, &report); err != nil {
					t.Fatal(err)
				}
				if report.Version != "2.1.0" || len(report.Runs) != 1 || report.Runs[0] == nil ||
					report.Runs[0].Tool == nil || report.Runs[0].Tool.Driver == nil ||
					report.Runs[0].Tool.Driver.Version != wantVersion {
					t.Fatalf("expected a SARIF 2.1.0 report from gosec %s", wantVersion)
				}
			}
			if err := run([]string{"-dir", root, "-fmt", format, "-out", output}, io.Discard); err == nil {
				t.Fatal("existing report overwritten")
			}
			after, err := os.ReadFile(output) // #nosec G304 -- Verify that exclusive creation preserved this test-owned report exactly.
			if err != nil || !bytes.Equal(after, raw) {
				t.Fatal("existing report changed", err)
			}
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(output, link); err != nil {
				t.Fatal(err)
			}
			if err := run([]string{"-dir", root, "-out", link}, io.Discard); err == nil {
				t.Fatal("report symlink accepted")
			}
			after, err = os.ReadFile(output) // #nosec G304 -- Verify the private symlink target was not modified.
			if err != nil || !bytes.Equal(after, raw) {
				t.Fatal("symlink target changed", err)
			}
		})
	}
}

func TestInvalidArgumentsAndEmptyModuleCannotProduceReport(t *testing.T) {
	t.Setenv("GOWORK", "off")
	root := fixture(t, map[string]string{})
	for _, extra := range [][]string{nil, {"-fmt", "yaml"}, {"unexpected-pattern"}, {"-unknown"}} {
		output := filepath.Join(t.TempDir(), "report.json")
		args := append([]string{"-dir", root, "-out", output}, extra...)
		if err := run(args, io.Discard); err == nil {
			t.Fatal("invalid or empty scan accepted", extra)
		}
		if _, err := os.Lstat(output); !os.IsNotExist(err) {
			t.Fatal("invalid scan produced report", err)
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write(raw []byte) (int, error) { return len(raw) - 1, nil }

func TestShortOrUnterminatedDiagnosticFailsClosed(t *testing.T) {
	w := &diagnosticWriter{output: shortWriter{}}
	if _, err := w.Write([]byte("ordinary diagnostic\n")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("short write accepted", err)
	}
	if !errors.Is(w.finish(), io.ErrShortWrite) {
		t.Fatal("short write was not retained")
	}
	w = &diagnosticWriter{output: io.Discard}
	if _, err := w.Write([]byte("Rule error: unterminated")); err != nil {
		t.Fatal(err)
	}
	if w.finish() == nil {
		t.Fatal("unterminated failure accepted")
	}
}
