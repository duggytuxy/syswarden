//go:build linux

package system

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestNativeUpdateRPMTriggerRefusalPrecedesReasonQuery(t *testing.T) {
	for _, test := range []struct{ name, prefix, path string }{
		{"retired-source-path", "FILETRIGGER", "/usr/lib/.build-id/ab/"},
		{"candidate-path", "TRANSFILETRIGGER", "/opt/syswarden/"},
		{"package-trigger", "TRIGGER", "syswarden-base"},
		{"malformed-inventory", "FILETRIGGER", "/opt/syswarden/"},
		{"ambiguous-path", "FILETRIGGER", "/opt/*"},
		{"query-failure", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := nativeRPMConsumerInstalledFixture(t, false)
			if test.name == "retired-source-path" {
				nativeRPMConsumerRetiredSourceFixture(t, plan)
			}
			if test.prefix != "" {
				nativeRPMConsumerTriggerFixture(t, plan, test.prefix, test.path)
			}
			if test.name == "malformed-inventory" {
				h := &plan.rpmState.Headers[1]
				v := h.Tags["FILETRIGGERINDEX"]
				v.Numbers = []uint64{1}
				h.Tags["FILETRIGGERINDEX"] = v
				nativeRPMConsumerSeal(t, plan.rpmState)
			}
			if test.name == "query-failure" {
				plan.rpmState = nil
			}
			read := func(context.Context, string, ...string) ([]byte, error) {
				t.Fatal("lossless RPM refusal reached a formatted native query")
				return nil, errors.New("unexpected query")
			}
			packages, reasons, err := observeNativeUpdateDatabaseWithReader(t.Context(), plan, false, read)
			if err == nil || packages != "" || reasons != "" {
				t.Fatalf("trigger refusal lost: packages=%q reasons=%q error=%v", packages, reasons, err)
			}
			if test.name == "retired-source-path" || test.name == "candidate-path" {
				if !strings.Contains(err.Error(), "unreviewed installed RPM trigger") {
					t.Fatalf("refusal did not reach the actual trigger consumer: %v", err)
				}
			}
		})
	}
}
func TestNativeUpdateRPMReasonQueryRequiresAdmittedTriggerInventory(t *testing.T) {
	plan := nativeRPMConsumerInstalledFixture(t, false)
	nativeRPMConsumerTriggerFixture(t, plan, "FILETRIGGER", "/opt/administrator/")
	read := func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("lossless RPM observation used formatted native query")
		return nil, errors.New("unexpected query")
	}
	packages, reasons, err := observeNativeUpdateDatabaseWithReader(t.Context(), plan, false, read)
	if err != nil || !validSHA256(packages) || !validSHA256(reasons) {
		t.Fatalf("admitted inventory lost proof: packages=%q reasons=%q error=%v", packages, reasons, err)
	}
	// A changed DNF reason is accepted as changed observation, never hidden by the
	// package digest. Its comparison against the original is the caller's gate.
	plan.rpmState.Reasons = strings.Replace(plan.rpmState.Reasons, "\tuser\n", "\tdependency\n", 1)
	nativeRPMConsumerSeal(t, plan.rpmState)
	nextPackages, nextReasons, err := observeNativeUpdateDatabaseWithReader(t.Context(), plan, false, read)
	if err != nil || nextPackages != packages || nextReasons == reasons {
		t.Fatalf("reason drift was hidden: %v", err)
	}
}

func TestNativeUpdateDatabaseUnknownFormatHasNoQuery(t *testing.T) {
	for _, format := range []string{"", "apk", "unknown"} {
		t.Run(format, func(t *testing.T) {
			read := func(context.Context, string, ...string) ([]byte, error) {
				t.Fatal("unknown package format reached a query")
				return nil, errors.New("unexpected query")
			}
			plan := &nativeUpdatePreparation{Format: format}
			if _, _, err := observeNativeUpdateDatabaseWithReader(context.Background(), plan, false, read); err == nil {
				t.Fatal("unknown database format accepted")
			}
			if _, err := observeNativeUpdateTriggersWithReader(context.Background(), plan, read); err == nil {
				t.Fatal("unknown trigger format accepted")
			}
		})
	}
}
