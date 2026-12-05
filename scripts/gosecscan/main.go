// Command gosecscan loads complete Go packages before running pinned gosec rules.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/analyzers"
	"github.com/securego/gosec/v2/issue"
	"github.com/securego/gosec/v2/report"
	"github.com/securego/gosec/v2/rules"
	"golang.org/x/tools/go/packages"
)

const scannerVersion = "v2.30.0"

// gosec reports some rule and SSA errors through its logger instead of returning
// them. Keep the raw log and refuse a successful scan when any such error occurs.
type diagnosticWriter struct {
	output  io.Writer
	pending []byte
	failure error
}

func (w *diagnosticWriter) inspect(line []byte) {
	for _, marker := range []string{"Error building the SSA representation", "Error running analyzer", "Error waiting for analyzers", "Panic when running SSA analyzer", "Rule error:", "panic:"} {
		if bytes.Contains(line, []byte(marker)) {
			w.failure = errors.Join(w.failure, fmt.Errorf("incomplete security analysis: %s", marker))
		}
	}
}

func (w *diagnosticWriter) Write(raw []byte) (int, error) {
	n, err := w.output.Write(raw)
	if n != len(raw) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.failure = errors.Join(w.failure, err)
	}
	for _, part := range bytes.SplitAfter(raw, []byte{'\n'}) {
		if len(w.pending)+len(part) > 64<<10 {
			w.failure = errors.Join(w.failure, errors.New("oversized security diagnostic"))
			w.pending = nil
			continue
		}
		w.pending = append(w.pending, part...)
		if len(w.pending) > 0 && w.pending[len(w.pending)-1] == '\n' {
			w.inspect(w.pending)
			w.pending = nil
		}
	}
	return n, err
}

func (w *diagnosticWriter) finish() error { w.inspect(w.pending); return w.failure }

func analyze(root string, diagnostics io.Writer) (*gosec.ReportInfo, error) {
	// Loading package patterns avoids go/packages splitting a long filename list
	// into incomplete command-line packages. Tests and generated test mains remain
	// in the Go loader's ordinary graph. No source file or rule is excluded.
	loaded, err := packages.Load(&packages.Config{Mode: gosec.LoadMode, Dir: root, Tests: true}, "./...")
	if err != nil {
		return nil, fmt.Errorf("load complete packages: %w", err)
	}
	if len(loaded) == 0 {
		return nil, errors.New("no packages loaded")
	}
	sort.Slice(loaded, func(i, j int) bool { return loaded[i].ID < loaded[j].ID })
	seen := make(map[string]bool)
	for _, pkg := range loaded {
		if pkg.ID == "" || seen[pkg.ID] || pkg.IllTyped || len(pkg.Errors) > 0 || pkg.Types == nil || pkg.TypesInfo == nil {
			return nil, fmt.Errorf("incomplete or duplicate package %q: %v", pkg.ID, pkg.Errors)
		}
		seen[pkg.ID] = true
	}
	output := &diagnosticWriter{output: diagnostics}
	logger := log.New(output, "[gosec] ", log.LstdFlags)
	result := gosec.NewReportInfo([]*issue.Issue{}, &gosec.Metrics{}, map[string][]gosec.Error{}).WithVersion(scannerVersion)
	for _, pkg := range loaded {
		// A separate analyzer keeps suppression and rule state local to one package.
		scanner := gosec.NewAnalyzer(gosec.NewConfig(), true, false, false, 1, logger)
		scanner.LoadRules(rules.Generate(false).RulesInfo())
		scanner.LoadAnalyzers(analyzers.Generate(false).AnalyzersInfo())
		scanner.CheckRules(pkg)
		scanner.CheckAnalyzers(pkg)
		issues, metrics, loadErrors := scanner.Report()
		if len(loadErrors) > 0 {
			return nil, fmt.Errorf("security analyzer loading errors: %v", loadErrors)
		}
		result.Issues = append(result.Issues, issues...)
		result.Stats.Merge(metrics)
	}
	if err := output.finish(); err != nil {
		return nil, err
	}
	if result.Stats.NumFiles == 0 {
		return nil, errors.New("empty security scan")
	}
	// Match the upstream CLI report step: the rule library counts source-suppressed
	// SSA findings in NumFound, but JSON Stats.found must count emitted issues.
	// Keep all emitted issues unchanged, including repeated package emissions.
	logger.Printf("Library findings before report normalization: %d; emitted issues: %d", result.Stats.NumFound, len(result.Issues))
	result.Stats.NumFound = len(result.Issues)
	if err := output.finish(); err != nil {
		return nil, err
	}
	return result, nil
}

func run(args []string, diagnostics io.Writer) error {
	flags := flag.NewFlagSet("gosecscan", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	directory := flags.String("dir", ".", "Complete module to scan, including tests")
	format := flags.String("fmt", "json", "json or sarif")
	output := flags.String("out", "", "New report path")
	sarifOutput := flags.String("sarif-out", "", "Also write this JSON scan as SARIF to a new file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || strings.TrimSpace(*output) == "" || (*format != "json" && *format != "sarif") || (*sarifOutput != "" && *format != "json") {
		return errors.New("invalid scan arguments")
	}
	root, err := filepath.Abs(*directory)
	if err != nil {
		return err
	}
	result, err := analyze(root, diagnostics)
	if err != nil {
		return err
	}
	if err := writeReport(*output, *format, root, result); err != nil {
		return err
	}
	if *sarifOutput != "" {
		return writeReport(*sarifOutput, "sarif", root, result)
	}
	return nil
}

func writeReport(path, format, root string, result *gosec.ReportInfo) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- Exclusive creation refuses existing files and symlinks for each private report.
	if err != nil {
		return err
	}
	return errors.Join(report.CreateReport(file, format, false, []string{root}, result), file.Close())
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
