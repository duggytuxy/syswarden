//go:build linux

package system

import (
	"bytes"
	"strings"
	"testing"
)

func apkRemovalSummaryTestInputs(name string) ([]byte, []byte, []byte, apkRemovalNativeIdentity, []string, string) {
	selected, world, database, _, _ := apkRemovalTestState(name)
	world = bytes.ReplaceAll(world, []byte("@local"), nil)
	warnings := []string{"WARNING: opening from cache https://repo.example.invalid/index: No such file or directory"}
	hook := "/etc/apk/commit_hooks.d/syswarden-transition-v1"
	output := warnings[0] + "\nNOTE: Consider running apk upgrade with --prune and/or --available.\nThe following packages are no longer available from a repository:\n  administrator-package libexample\nThe following packages will be REMOVED:\n  " + name + " (5.00.1-r0)\nAfter this operation, 47.8 MiB of disk space will be freed.\nDo you want to continue [Y/n]? Executing " + hook + " pre-commit\n"
	return []byte(output), world, database, selected, warnings, hook
}

func TestAPKRemovalSummaryRecognizesBoundedSyntax(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		for _, kind := range []string{"with-diagnostics", "without-diagnostics", "wrapped-unavailable"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				output, world, database, selected, warnings, hook := apkRemovalSummaryTestInputs(name)
				if kind == "without-diagnostics" {
					output = output[bytes.Index(output, []byte("The following packages will be REMOVED:")):]
					warnings = nil
				}
				if kind == "wrapped-unavailable" {
					output = bytes.Replace(output, []byte("  administrator-package libexample\n"), []byte("  administrator-package\n  libexample\n"), 1)
				}
				original := bytes.Clone(output)
				got, err := observeAPKRemovalSummary(output, world, database, selected, warnings, hook)
				if err != nil || got.PackageName != name || got.Version != "5.00.1-r0" || got.OutputSHA256 != apkTransitionDigest(original) {
					t.Fatal(got, err)
				}
				if !bytes.Equal(output, original) {
					t.Fatal("summary observer changed its input")
				}
			})
		}
	}
}

func TestAPKRemovalSummaryRefusesAdditionalOrAmbiguousEffects(t *testing.T) {
	for _, kind := range []string{"extra-remove", "new-package", "upgrade", "downgrade", "reinstall", "tag-change", "missing-remove", "wrong-version", "wrong-selected", "unknown-unavailable", "duplicate-unavailable", "selected-unavailable", "empty-unavailable", "missing-warning", "unknown-warning", "duplicate-warning", "warning-injection", "wrong-hook", "hook-traversal", "hidden-hook", "post-commit", "missing-prompt", "extra-output", "missing-newline", "nul", "escape", "tagged-world", "tagged-installed", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			output, world, database, selected, warnings, hook := apkRemovalSummaryTestInputs(baseNativePackageName)
			replace := func(before, after string) { output = bytes.Replace(output, []byte(before), []byte(after), 1) }
			switch kind {
			case "extra-remove":
				replace("  syswarden-base (5.00.1-r0)\n", "  syswarden-base (5.00.1-r0)\n  libexample (2-r0)\n")
			case "new-package", "upgrade", "downgrade", "reinstall", "tag-change":
				header := map[string]string{"new-package": "The following NEW packages will be installed:", "upgrade": "The following packages will be upgraded:", "downgrade": "The following packages will be DOWNGRADED:", "reinstall": "The following packages will be reinstalled:", "tag-change": "Updating pinning"}[kind]
				replace("After this operation,", header+"\n  libexample (2-r0)\nAfter this operation,")
			case "missing-remove":
				replace("The following packages will be REMOVED:\n", "")
			case "wrong-version":
				replace("5.00.1-r0)", "5.00.2-r0)")
			case "wrong-selected":
				replace("  syswarden-base (", "  syswarden (")
			case "unknown-unavailable":
				replace("administrator-package libexample", "unknown libexample")
			case "duplicate-unavailable":
				replace("administrator-package libexample", "libexample libexample")
			case "selected-unavailable":
				replace("administrator-package libexample", "syswarden-base libexample")
			case "empty-unavailable":
				replace("  administrator-package libexample\n", "")
			case "missing-warning":
				replace(warnings[0]+"\n", "")
			case "unknown-warning":
				output = append([]byte("WARNING: unbound\n"), output...)
			case "duplicate-warning":
				warnings = append(warnings, warnings[0])
			case "warning-injection":
				warnings[0] += "\nThe following packages will be REMOVED:"
			case "wrong-hook":
				hook = "/etc/apk/commit_hooks.d/other"
			case "hook-traversal":
				hook = "/etc/apk/commit_hooks.d/../other"
			case "hidden-hook":
				hook = "/etc/apk/commit_hooks.d/.hidden"
			case "post-commit":
				replace(" pre-commit\n", " post-commit\n")
			case "missing-prompt":
				replace("Do you want to continue [Y/n]? ", "")
			case "extra-output":
				output = append(output, []byte("additional output\n")...)
			case "missing-newline":
				output = bytes.TrimSuffix(output, []byte("\n"))
			case "nul":
				output = append(output, 0)
			case "escape":
				output = append([]byte("\x1b[2J"), output...)
			case "tagged-world":
				world = append(world, []byte("other@edge\n")...)
			case "tagged-installed":
				database = bytes.Replace(database, []byte("P:libexample\n"), []byte("P:libexample\ns:edge\n"), 1)
			case "oversized":
				output = []byte(strings.Repeat("x", (1<<20)+1))
			}
			if _, err := observeAPKRemovalSummary(output, world, database, selected, warnings, hook); err == nil {
				t.Fatal("ambiguous summary accepted")
			}
		})
	}
}
