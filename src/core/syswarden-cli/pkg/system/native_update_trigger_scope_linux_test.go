//go:build linux

package system

import "testing"

func TestNativeUpdateTriggerScopeIncludesRetiredSourcePaths(t *testing.T) {
	plan := &nativeUpdatePreparation{Format: packageFormatRPM}
	plan.Source.Archive.Members = []nativeUpdateMember{{Path: "usr/lib/.build-id/ab/old"}, {Path: "opt/syswarden/retired-owned-entry"}}
	plan.Candidate.Archive.Members = []nativeUpdateMember{{Path: "usr/lib/.build-id/cd/new"}, {Path: "opt/syswarden/new-owned-entry"}}
	for _, format := range []string{packageFormatDEB, packageFormatRPM} {
		plan.Format = format
		for _, name := range []string{"/usr/lib/.build-id/ab", "/usr/lib/.build-id/ab/old", "/opt/syswarden/retired-owned-entry", "/usr/lib/.build-id/cd/new", "/opt/syswarden/new-owned-entry"} {
			if got, err := nativeUpdateTransactionTriggerMatches(name, plan); err != nil || !got {
				t.Fatal("transaction side escaped foreign-trigger review", format, name, got, err)
			}
		}
		if got, err := nativeUpdateTransactionTriggerMatches("/opt/operator", plan); err != nil || got {
			t.Fatal("unrelated path was selected", format, got, err)
		}
		if _, err := nativeUpdateTransactionTriggerMatches("/opt/../opt", plan); err == nil {
			t.Fatal("noncanonical trigger was accepted", format)
		}
	}
	plan.Format = packageFormatRPM
	if got, err := nativeUpdateTransactionTriggerMatches("/opt/sysward", plan); err != nil || !got {
		t.Fatal("RPM prefix overlap escaped conservative review", got, err)
	}
	plan.Format = packageFormatDEB
	if got, err := nativeUpdateTransactionTriggerMatches("/opt/sysward", plan); err != nil || got {
		t.Fatal("Debian file interests lost component boundaries", got, err)
	}
}
