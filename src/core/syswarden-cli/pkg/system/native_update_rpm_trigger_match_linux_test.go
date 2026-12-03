//go:build linux

package system

import (
	"strings"
	"testing"
)

func TestNativeRPMTriggerPrefixPreservesNativeByteMeaning(t *testing.T) {
	for _, test := range []struct {
		name, prefix, member string
		match, refuse        bool
	}{
		{"component-collision", "/opt/syswarden", "opt/syswarden-addon/data", true, false},
		{"slash-excludes-collision", "/opt/syswarden/", "opt/syswarden-addon/data", false, false},
		{"partial-basename", "/opt/syswarden/bin/syswarden-cl", "opt/syswarden/bin/syswarden-cli", true, false},
		{"slash-excludes-file", "/opt/syswarden/bin/syswarden-cli/", "opt/syswarden/bin/syswarden-cli", false, false},
		{"root-prefix", "/", "opt/syswarden/bin/syswarden-cli", true, false},
		{"empty-prefix", "", "opt/syswarden/bin/syswarden-cli", false, true},
		{"dot-component", "/opt/../opt/syswarden", "opt/syswarden/bin/syswarden-cli", false, true},
		{"double-slash", "/opt//syswarden", "opt/syswarden/bin/syswarden-cli", false, true},
		{"unknown-pattern", "/opt/*", "opt/syswarden/bin/syswarden-cli", false, true},
		{"invalid-byte", "/opt/\xff", "opt/syswarden/bin/syswarden-cli", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			archive := nativeUpdateArchive{Members: []nativeUpdateMember{{Path: test.member}}}
			match, err := nativeRPMTriggerPrefixMatches(test.prefix, archive)
			if (err != nil) != test.refuse || match != test.match {
				t.Fatalf("match=%v error=%v", match, err)
			}
		})
	}
}

func TestNativeRPMTriggerPrefixControlsReachLosslessConsumer(t *testing.T) {
	for _, test := range []struct {
		name, prefix string
		refuse       bool
	}{
		{"partial-basename-refuses", "/opt/syswarden/bin/syswarden-cl", true},
		{"trailing-slash-remains-distinct", "/opt/syswarden/bin/syswarden-cli/", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := nativeRPMConsumerInstalledFixture(t, false)
			nativeRPMConsumerTriggerFixture(t, plan, "TRANSFILETRIGGER", test.prefix)
			_, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan))
			if (err != nil) != test.refuse {
				t.Fatalf("refusal=%v error=%v", test.refuse, err)
			}
			if test.refuse && !strings.Contains(err.Error(), "unreviewed installed RPM trigger") {
				t.Fatalf("did not reach the actual native trigger consumer: %v", err)
			}
		})
	}
}

func TestNativeRPMMatcherDoesNotChangeDEBComponentBoundary(t *testing.T) {
	archive := nativeUpdateArchive{Members: []nativeUpdateMember{{Path: "opt/syswarden-addon/data"}}}
	match, err := nativeUpdateTriggerMatches("/opt/syswarden", archive)
	if err != nil || match {
		t.Fatalf("dpkg component boundary changed: match=%v error=%v", match, err)
	}
}
