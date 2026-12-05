//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const apkMappedRuntimeExample = "00400000-00402000 r-xp 00000000 08:01 123 /sbin/apk\n" +
	"00402000-00403000 rw-p 00002000 08:01 123 /sbin/apk\n" +
	"00403000-00404000 rw-p 00000000 00:00 0\n" +
	"7fff00000000-7fff00002000 r-xp 00000000 00:00 0 [vdso]\n"

func TestAPKRemovalMappedRuntimeParsesBoundedKernelRows(t *testing.T) {
	wire := []byte(apkMappedRuntimeExample)
	before := bytes.Clone(wire)
	rows, err := parseAPKRemovalRuntimeMappings(wire)
	if err != nil || len(rows) != 2 || rows[0].Address != "400000-402000" || rows[0].Path != "/sbin/apk" || rows[0].Inode != 123 || rows[1].Permissions != "rw-p" || !bytes.Equal(wire, before) {
		t.Fatal(rows, err)
	}
	// A display device is deliberately not used as an independent stat device.
	if _, err := parseAPKRemovalRuntimeMappings([]byte(strings.ReplaceAll(apkMappedRuntimeExample, "08:01", "00:2a"))); err != nil {
		t.Fatal("kernel display device was mistaken for a stat binding", err)
	}
}

func TestAPKRemovalMappedRuntimeRefusesAmbiguousRows(t *testing.T) {
	for name, wire := range map[string]string{
		"empty":                "",
		"missing-newline":      strings.TrimSuffix(apkMappedRuntimeExample, "\n"),
		"nul":                  apkMappedRuntimeExample + "\x00",
		"deleted":              strings.ReplaceAll(apkMappedRuntimeExample, "/sbin/apk", "/sbin/apk (deleted)"),
		"space":                strings.ReplaceAll(apkMappedRuntimeExample, "/sbin/apk", "/sbin/apk extra"),
		"escaped":              strings.ReplaceAll(apkMappedRuntimeExample, "/sbin/apk", "/sbin/apk\\012"),
		"relative":             strings.ReplaceAll(apkMappedRuntimeExample, "/sbin/apk", "sbin/apk"),
		"unclean":              strings.ReplaceAll(apkMappedRuntimeExample, "/sbin/apk", "/sbin/../apk"),
		"unlabelled-file":      strings.ReplaceAll(apkMappedRuntimeExample, " /sbin/apk", ""),
		"unknown-label":        strings.ReplaceAll(apkMappedRuntimeExample, "[vdso]", "[foreign]"),
		"anonymous-executable": strings.ReplaceAll(apkMappedRuntimeExample, " [vdso]", ""),
		"shared":               strings.ReplaceAll(apkMappedRuntimeExample, "r-xp", "r-xs"),
		"write-execute":        strings.ReplaceAll(apkMappedRuntimeExample, "r-xp", "rwxp"),
		"overlap":              strings.ReplaceAll(apkMappedRuntimeExample, "00402000-00403000", "00401000-00403000"),
		"reverse":              strings.ReplaceAll(apkMappedRuntimeExample, "00400000-00402000", "00402000-00400000"),
		"unaligned":            strings.ReplaceAll(apkMappedRuntimeExample, "00400000-00402000", "00400001-00402000"),
		"address-overflow":     strings.ReplaceAll(apkMappedRuntimeExample, "00400000-00402000", "10000000000000000-10000000000002000"),
		"inode-overflow":       strings.ReplaceAll(apkMappedRuntimeExample, "123", "18446744073709551616"),
		"inode-leading-zero":   strings.ReplaceAll(apkMappedRuntimeExample, "123", "0123"),
		"zero-file-device":     strings.ReplaceAll(apkMappedRuntimeExample, "08:01", "00:00"),
		"anonymous-device":     strings.ReplaceAll(apkMappedRuntimeExample, "00:00 0", "08:01 0"),
		"anonymous-offset":     strings.ReplaceAll(apkMappedRuntimeExample, "00000000 00:00 0", "00001000 00:00 0"),
		"no-files":             "7fff00000000-7fff00002000 r-xp 00000000 00:00 0 [vdso]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := parseAPKRemovalRuntimeMappings([]byte(wire)); err == nil || got != nil {
				t.Fatal("ambiguous runtime admitted", got, err)
			}
		})
	}
}

// Only fixture setup reads names from its own inert child to form expectations.
// Production observation requires independently authenticated input bindings.
func apkMappedRuntimeFixtureBindings(t *testing.T, native apkNativeProcess) []apkRemovalRuntimeBinding {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", native.PID)) // #nosec G304 -- Original owned fixture PID, fixed procfs file.
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parseAPKRemovalRuntimeMappings(raw)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, row := range rows {
		names[row.Path] = true
	}
	var bindings []apkRemovalRuntimeBinding
	for name := range names {
		wire, err := os.ReadFile(name) // #nosec G304 -- Test-only expectation capture from the original inert child, never a production fallback.
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		bindings = append(bindings, apkRemovalRuntimeBinding{name, nativeActivationRuntimeFile{apkTransitionStat(info.Sys().(*syscall.Stat_t)), apkTransitionDigest(wire)}})
	}
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].Path < bindings[j].Path })
	return bindings
}

func TestAPKRemovalMappedRuntimeRequiresActualMappedFiles(t *testing.T) {
	t.Setenv("GODEBUG", "decoratemappings=0")
	_, native, _, _, _, _, _ := apkLockRetentionFixture(t)
	bindings := apkMappedRuntimeFixtureBindings(t, native)
	digest, err := apkRemovalRuntimeBindingsDigest(bindings)
	if err != nil {
		t.Fatal(err)
	}
	got, err := observeAPKRemovalMappedRuntime(t.Context(), native, bindings)
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		if got != (apkRemovalMappedRuntimeObservation{}) {
			t.Fatal("permission refusal returned authority")
		}
		t.Skip("host cannot open actual mapped-file descriptors; native positive scenario remains required")
	}
	if err != nil || got.Native != native || got.InputsSHA256 != digest || got.Objects != len(bindings) || !validSHA256(got.MapsSHA256) {
		t.Fatal(got, err)
	}
	bindings[0].File.SHA256 = strings.Repeat("a", 64)
	if _, err := observeAPKRemovalMappedRuntime(t.Context(), native, bindings); err == nil {
		t.Fatal("foreign mapped bytes accepted")
	}
}

func TestAPKRemovalMappedRuntimeRejectsIncompleteAuthority(t *testing.T) {
	t.Setenv("GODEBUG", "decoratemappings=0")
	_, native, _, _, _, _, _ := apkLockRetentionFixture(t)
	bindings := apkMappedRuntimeFixtureBindings(t, native)
	for _, kind := range []string{"nil-context", "cancelled", "foreign-parent", "foreign-generation", "empty", "duplicate", "bad-digest", "bad-inode", "bad-size", "missing-native"} {
		t.Run(kind, func(t *testing.T) {
			copy := append([]apkRemovalRuntimeBinding(nil), bindings...)
			process := native
			ctx := t.Context()
			switch kind {
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "foreign-parent":
				process.ParentPID++
			case "foreign-generation":
				process.Start++
			case "empty":
				copy = nil
			case "duplicate":
				copy = append(copy, copy[0])
			case "bad-digest":
				copy[0].File.SHA256 = "invalid"
			case "bad-inode":
				copy[0].File.Identity.Inode = 0
			case "bad-size":
				copy[0].File.Identity.Size = 1 << 30
			case "missing-native":
				copy[0].Path = "/absent-input"
			}
			if got, err := observeAPKRemovalMappedRuntime(ctx, process, copy); err == nil || got != (apkRemovalMappedRuntimeObservation{}) {
				t.Fatal("incomplete runtime admitted", got, err)
			}
		})
	}
}
