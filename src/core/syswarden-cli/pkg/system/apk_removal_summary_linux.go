//go:build linux

package system

import (
	"bytes"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
)

var apkRemovalSummaryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+_.-]{0,255}$`)
var apkRemovalSummarySize = regexp.MustCompile(`^[0-9]{1,20}(\.[0-9])? (B|KiB|MiB|GiB|TiB|PiB|EiB)$`)

type apkRemovalSummaryObservation struct {
	PackageName  string `json:"package_name"`
	Version      string `json:"version"`
	OutputSHA256 string `json:"output_sha256"`
}

// This parser recognizes only the bounded APK 3.0.8 interactive verbose format
// for a single removal with untagged original inputs. The caller independently
// binds the actual native implementation, argv, complete live stdout inode,
// expected diagnostics, first commit hook and original state under the native
// lock. Parsing bytes alone supplies none of those bindings or erase authority.
// In particular, a simulated or previously captured summary is not a live plan.
func observeAPKRemovalSummary(output, world, database []byte, selected apkRemovalNativeIdentity, warnings []string, firstHook string) (apkRemovalSummaryObservation, error) {
	if filepath.Clean(firstHook) != firstHook || filepath.Dir(firstHook) != "/etc/apk/commit_hooks.d" || !apkRemovalSummaryName.MatchString(filepath.Base(firstHook)) || strings.HasPrefix(filepath.Base(firstHook), ".") {
		return apkRemovalSummaryObservation{}, errors.New("APK removal first hook path is outside the fixed boundary")
	}
	return observeAPKRemovalSummaryBoundary(output, world, database, selected, warnings, "Do you want to continue [Y/n]? Executing "+firstHook+" pre-commit", true)
}

// This exact pre-confirmation suffix omits both the trailing newline and any
// hook execution. The live input owner must separately bind stdin, stdout and
// the real traced native process. Recognizing a prompt is not lock custody.
func observeAPKRemovalConfirmationSummary(output, world, database []byte, selected apkRemovalNativeIdentity, warnings []string) (apkRemovalSummaryObservation, error) {
	return observeAPKRemovalSummaryBoundary(output, world, database, selected, warnings, "Do you want to continue [Y/n]? ", false)
}

func observeAPKRemovalSummaryBoundary(output, world, database []byte, selected apkRemovalNativeIdentity, warnings []string, boundary string, newline bool) (apkRemovalSummaryObservation, error) {
	var empty apkRemovalSummaryObservation
	refuse := func() (apkRemovalSummaryObservation, error) {
		return empty, errors.New("APK removal summary is incomplete or outside the admitted single-removal format")
	}
	if len(output) == 0 || len(output) > 1<<20 || bytes.ContainsAny(output, "\x00\r\x1b") || len(warnings) > 64 {
		return refuse()
	}
	if err := attestAPKRemovalUntaggedInputs(world, database, selected); err != nil {
		return empty, err
	}
	for _, value := range output {
		if value != '\n' && (value < 0x20 || value > 0x7e) {
			return refuse()
		}
	}
	records, fields, err := apkExecutionDatabase(database, selected.PackageName, false)
	if err != nil {
		return empty, err
	}
	for name := range records {
		if !apkRemovalSummaryName.MatchString(name) {
			return refuse()
		}
	}
	lines := strings.Split(string(output), "\n")
	if newline {
		if lines[len(lines)-1] != "" {
			return refuse()
		}
		lines = lines[:len(lines)-1]
	}
	take := func(expected string) bool {
		if len(lines) == 0 || lines[0] != expected {
			return false
		}
		lines = lines[1:]
		return true
	}
	seenWarnings := make(map[string]bool, len(warnings))
	for _, warning := range warnings {
		if len(warning) > 4096 || !strings.HasPrefix(warning, "WARNING: ") || strings.ContainsAny(warning, "\n\r\x00\x1b") || seenWarnings[warning] || !take(warning) {
			return refuse()
		}
		seenWarnings[warning] = true
	}
	if len(lines) > 0 && lines[0] == "NOTE: Consider running apk upgrade with --prune and/or --available." {
		lines = lines[1:]
		if !take("The following packages are no longer available from a repository:") {
			return refuse()
		}
		seen := map[string]bool{}
		for len(lines) > 0 && strings.HasPrefix(lines[0], "  ") {
			line := lines[0][2:]
			lines = lines[1:]
			names := strings.Fields(line)
			if len(names) == 0 || strings.Join(names, " ") != line {
				return refuse()
			}
			for _, name := range names {
				if name == selected.PackageName || records[name] == "" || seen[name] {
					return refuse()
				}
				seen[name] = true
			}
		}
		if len(seen) == 0 {
			return refuse()
		}
	}
	if !take("The following packages will be REMOVED:") || !take("  "+selected.PackageName+" ("+fields["V"]+")") || len(lines) != 2 {
		return refuse()
	}
	const prefix = "After this operation, "
	const suffix = " of disk space will be freed."
	if !strings.HasPrefix(lines[0], prefix) || !strings.HasSuffix(lines[0], suffix) {
		return refuse()
	}
	size := strings.TrimSuffix(strings.TrimPrefix(lines[0], prefix), suffix)
	if !apkRemovalSummarySize.MatchString(size) || lines[1] != boundary {
		return refuse()
	}
	return apkRemovalSummaryObservation{selected.PackageName, fields["V"], apkTransitionDigest(output)}, nil
}
