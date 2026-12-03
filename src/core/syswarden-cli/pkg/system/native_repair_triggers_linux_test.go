//go:build linux

package system

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeRepairTriggerQueueRequiresCleanPackageRecords(t *testing.T) {
	const selected = "syswarden-base\tinstalled\t\t\n"
	for _, test := range []struct {
		name string
		rows string
		ok   bool
	}{
		{"installed", selected + "libc6:amd64\tinstalled\t\t\nforeign\tconfig-files\t\t\n", true},
		{"qualified product", "syswarden-base:amd64\tinstalled\t\t\n", true},
		{"wrong product architecture", "syswarden-base:i386\tinstalled\t\t\n", false},
		{"other architecture", selected + "libc6:i386\tinstalled\t\t\nlibc6:amd64\tinstalled\t\t\n", true},
		{"pending state", selected + "foreign\ttriggers-pending\t\t\n", false},
		{"awaited state", selected + "foreign\ttriggers-awaited\t\t\n", false},
		{"incorporated name", selected + "foreign\tinstalled\tupdate-menu\t\n", false},
		{"awaited package", selected + "foreign\tinstalled\t\tother:amd64\n", false},
		{"selected trigger", "syswarden-base\tinstalled\tldconfig\t\n", false},
		{"partial selected", "syswarden-base\thalf-configured\t\t\n", false},
		{"missing selection", "foreign\tinstalled\t\t\n", false},
		{"second selected", selected + "syswarden-base:i386\tinstalled\t\t\n", false},
		{"duplicate", selected + "foreign\tinstalled\t\t\nforeign\tconfig-files\t\t\n", false},
		{"unknown state", selected + "foreign\tunknown\t\t\n", false},
		{"malformed", selected + "foreign\tinstalled\t\n", false},
		{"truncated", "syswarden-base\tinstalled\t\t", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateNativeRepairTriggerQueue([]byte(test.rows), "syswarden-base")
			if (err == nil) != test.ok {
				t.Fatalf("unexpected trigger inventory result: %v", err)
			}
		})
	}
}

func TestNativeRepairInstalledTriggerDeclarations(t *testing.T) {
	for _, tc := range []struct {
		name, leaf string
		ok         bool
	}{
		{"no product declaration", "foreign.triggers", true},
		{"installed declaration", "syswarden-base.triggers", false},
		{"architecture-qualified declaration", "syswarden-base:amd64.triggers", false},
		{"dangling declaration", "syswarden-base.triggers", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, _, _ := activationOpenRCFixture(t)
			if err := os.MkdirAll(filepath.Join(host.root, "var/lib/dpkg/info"), 0750); err != nil {
				t.Fatal(err)
			}
			relative := "var/lib/dpkg/info/" + tc.leaf
			if tc.name == "dangling declaration" {
				nativeOpenRCLink(t, host, relative, "missing")
			} else {
				nativeOpenRCWrite(t, host, relative, "activate-noawait update-menu\n", 0644)
			}
			root, err := os.OpenRoot(host.root)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			reader := &nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
			if err := attestNativeRepairInstalledTriggers(reader, "syswarden-base"); (err == nil) != tc.ok {
				t.Fatalf("unexpected installed trigger declaration result: %v", err)
			}
		})
	}
}

func TestNativeRepairInstalledPathsBoundRemovalTriggers(t *testing.T) {
	archive := nativeUpdateArchive{Members: []nativeUpdateMember{{Path: "opt/syswarden"}, {Path: "opt/syswarden/bin/syswarden-cli"}}}
	const files = "/opt/syswarden\n/opt/syswarden/bin/syswarden-cli\n"
	for _, tc := range []struct {
		name, rows string
		ok         bool
	}{
		{"exact archive", files, true},
		{"root marker and shared parents", "/.\n/opt\n/opt/syswarden/bin\n" + files, true},
		{"old-only entry", files + "/etc/foreign/old\n", false},
		{"diversion text", files + "local diversion from: /usr/local/bin/test\n", false},
		{"aliased parent", files + "/opt/syswarden/../other\n", false},
		{"missing member", "/.\n/opt/syswarden/bin/syswarden-cli\n", false},
		{"duplicate", files + "/opt/syswarden\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateNativeRepairInstalledPaths([]byte(tc.rows), archive); (err == nil) != tc.ok {
				t.Fatalf("unexpected file inventory: %v", err)
			}
		})
	}
}
