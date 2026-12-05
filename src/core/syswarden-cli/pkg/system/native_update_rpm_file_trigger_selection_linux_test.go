//go:build linux

package system

import (
	"errors"
	"reflect"
	"testing"
)

func nativeRPMGroupedTriggerFixture(t *testing.T, after bool, family string) (*nativeUpdatePreparation, map[string]nativeRPMQueryTag) {
	t.Helper()
	plan := nativeRPMConsumerInstalledFixture(t, after)
	nativeRPMConsumerTriggerFixture(t, plan, family, "/opt/syswarden")
	tags := plan.rpmState.Headers[len(plan.rpmState.Headers)-1].Tags
	for name, values := range map[string][]string{
		"NAME":    {"/unrelated", "/opt/syswarden/bin", "/opt/syswarden/bin/syswarden-cl"},
		"VERSION": {"", "", ""}, "SCRIPTS": {"first body\n", "second body\n"}, "SCRIPTPROG": {"/bin/sh", "<lua>"},
	} {
		tag := nativeRPMQueryTag{Kind: "strings", Present: true}
		for _, value := range values {
			tag.Strings = append(tag.Strings, []byte(value))
		}
		tags[family+name] = tag
	}
	for name, values := range map[string][]uint64{
		"FLAGS": {1 << 18, 1 << 18, 1 << 16}, "INDEX": {0, 0, 1}, "PRIORITIES": {300, 100}, "SCRIPTFLAGS": {0, 1},
	} {
		tags[family+name] = nativeRPMQueryTag{Kind: "numbers", Present: true, Numbers: values}
	}
	nativeRPMConsumerSeal(t, plan.rpmState)
	return plan, tags
}

func TestNativeRPMFileTriggerRefusalBindsReviewedScriptGroups(t *testing.T) {
	for _, after := range []bool{false, true} {
		for _, family := range []string{"FILETRIGGER", "TRANSFILETRIGGER"} {
			plan, _ := nativeRPMGroupedTriggerFixture(t, after, family)
			value, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan))
			var refusal *nativeRPMFileTriggerRefusal
			if value != "" || !errors.As(err, &refusal) || refusal.StateSHA256 != plan.rpmState.ProofSHA256 {
				t.Fatalf("review produced no bounded file-trigger refusal: %q %v", value, err)
			}
			want := []nativeRPMFileTrigger{
				{Owner: "vendor\t0\t1\t1\tx86_64", Family: family, Index: 0, Sense: 1 << 18, InputRole: "source",
					Priority: 300, PriorityPresent: true, ScriptFlagsPresent: true, Interpreter: "/bin/sh", ScriptSHA256: apkTransitionDigest([]byte("first body\n")),
					Prefixes: []nativeRPMFileTriggerPrefix{{"/unrelated", false, false}, {"/opt/syswarden/bin", true, true}}},
				{Owner: "vendor\t0\t1\t1\tx86_64", Family: family, Index: 1, Sense: 1 << 16, InputRole: "candidate",
					Priority: 100, PriorityPresent: true, ScriptFlags: 1, ScriptFlagsPresent: true, Interpreter: "<lua>", ScriptSHA256: apkTransitionDigest([]byte("second body\n")),
					Prefixes: []nativeRPMFileTriggerPrefix{{"/opt/syswarden/bin/syswarden-cl", true, true}}},
			}
			if family == "TRANSFILETRIGGER" {
				want[0].PostUnQueueInput = &nativeRPMPostUnQueueInput{FirstPrefix: "/unrelated", EarlierIndicesPresent: true}
			}
			if !reflect.DeepEqual(refusal.Triggers, want) {
				t.Fatalf("review lost a native phase, script association or archive role: %#v", refusal.Triggers)
			}
		}
	}
}

func TestNativeRPMPostUnQueueInputKeepsNativeOrderAndIndexGaps(t *testing.T) {
	const family = "TRANSFILETRIGGER"
	for _, tc := range []struct {
		name         string
		firstPrefix  string
		gap          bool
		withPriority bool
		sourceMatch  bool
	}{
		{"later-prefix-only", "/zz-vendor", false, true, false},
		{"source-prefix", "/opt/syswarden/bin", false, true, true},
		{"index-gap", "/opt/syswarden/bin", true, true, true},
		{"missing-priorities", "/opt/syswarden/bin", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, tags := nativeRPMGroupedTriggerFixture(t, false, family)
			names := tags[family+"NAME"].Strings
			names[0], names[1], names[2] = []byte("/unrelated"), []byte(tc.firstPrefix), []byte("/opt/syswarden")
			indices := tags[family+"INDEX"].Numbers
			indices[1] = 1
			if tc.gap {
				indices[0] = 1
				names[0] = []byte(tc.firstPrefix)
			}
			for i := range names {
				tags[family+"FLAGS"].Numbers[i] = 1 << 18
			}
			if !tc.withPriority {
				tags[family+"PRIORITIES"] = nativeRPMQueryTag{Kind: "numbers"}
			}
			nativeRPMConsumerSeal(t, plan.rpmState)
			value, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan))
			var refusal *nativeRPMFileTriggerRefusal
			if value != "" || !errors.As(err, &refusal) || len(refusal.Triggers) != 1 {
				t.Fatalf("post-uninstall review lost the original refusal: %q %v", value, err)
			}
			got := refusal.Triggers[0]
			want := nativeRPMPostUnQueueInput{FirstPrefix: tc.firstPrefix, EarlierIndicesPresent: !tc.gap, SourceArchiveMatches: tc.sourceMatch}
			if got.Index != 1 || got.PostUnQueueInput == nil || *got.PostUnQueueInput != want || got.PriorityPresent != tc.withPriority {
				t.Fatalf("unexpected post-uninstall queue inputs: %+v, priority present %t", got.PostUnQueueInput, got.PriorityPresent)
			}
		})
	}
}

func TestNativeRPMFileTriggerRefusesAmbiguousSelectedGroup(t *testing.T) {
	const family = "TRANSFILETRIGGER"
	for _, name := range []string{"mixed-sense", "unknown-sense", "condition"} {
		t.Run(name, func(t *testing.T) {
			plan, tags := nativeRPMGroupedTriggerFixture(t, false, family)
			switch name {
			case "mixed-sense":
				tags[family+"FLAGS"].Numbers[1] = 1 << 16
			case "unknown-sense":
				tags[family+"FLAGS"].Numbers[2] = 1
			case "condition":
				tags[family+"VERSION"].Strings[0] = []byte("1")
			}
			nativeRPMConsumerSeal(t, plan.rpmState)
			value, err := observeNativeRPMTriggers(t.Context(), nativeObservationInputsForUpdate(plan))
			var partial *nativeRPMFileTriggerRefusal
			if value != "" || err == nil || errors.As(err, &partial) {
				t.Fatalf("ambiguous group returned a usable or partial result: %q %v", value, err)
			}
		})
	}
}

func TestNativeRPMFileTriggerKeepsBothArchiveOverlapsWithoutExecutionAuthority(t *testing.T) {
	const family = "TRANSFILETRIGGER"
	plan, _ := nativeRPMGroupedTriggerFixture(t, false, family)
	view := nativeObservationInputsForUpdate(plan)
	view.Source.Archive.Members = []nativeUpdateMember{{Path: "unrelated/source-only"}}
	view.Candidate.Archive.Members = []nativeUpdateMember{{Path: "opt/syswarden/bin/syswarden-cli"}}
	header := plan.rpmState.Headers[len(plan.rpmState.Headers)-1]
	groups, err := nativeRPMFileTriggersForHeader(header, "vendor", family, view)
	if err != nil || len(groups) != 2 {
		t.Fatal("native role overlap was lost", groups, err)
	}
	want := []nativeRPMFileTriggerPrefix{{"/unrelated", true, false}, {"/opt/syswarden/bin", false, true}}
	if groups[0].InputRole != "source" || !reflect.DeepEqual(groups[0].Prefixes, want) || groups[1].InputRole != "candidate" || !reflect.DeepEqual(groups[1].Prefixes, []nativeRPMFileTriggerPrefix{{"/opt/syswarden/bin/syswarden-cl", false, true}}) {
		t.Fatalf("removal and installation inputs were conflated: %#v", groups)
	}
	if input := groups[0].PostUnQueueInput; input == nil || !input.SourceArchiveMatches || input.FirstPrefix != "/unrelated" || groups[1].PostUnQueueInput != nil {
		t.Fatalf("post-uninstall queue did not retain its original archive role: %#v", groups)
	}
}
