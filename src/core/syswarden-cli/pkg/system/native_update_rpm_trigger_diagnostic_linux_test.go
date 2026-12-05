//go:build linux

package system

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestNativeRPMBasePreflightReportsReviewedSystemdRequestBeforeJournal(t *testing.T) {
	const family = "TRANSFILETRIGGER"
	const script = "# We restart remaining system services that should be restarted here.\n/usr/lib/systemd/systemd-update-helper system-restart || :"
	plan := nativeRPMConsumerInstalledFixture(t, false)
	plan.SourceContract = nativeUpdateProtocol
	originalReasons := plan.rpmState.Reasons
	nativeRPMConsumerTriggerFixture(t, plan, family, "/opt/syswarden")
	tags := plan.rpmState.Headers[1].Tags
	setStrings := func(name string, values ...string) {
		tag := nativeRPMQueryTag{Kind: tags[name].Kind, Present: true}
		for _, value := range values {
			tag.Strings = append(tag.Strings, []byte(value))
		}
		tags[name] = tag
	}
	setNumbers := func(name string, values ...uint64) {
		tags[name] = nativeRPMQueryTag{Kind: tags[name].Kind, Present: true, Numbers: values}
	}
	setStrings("NAME", "systemd")
	setStrings("VERSION", "257")
	setStrings("RELEASE", "23.el10_2.2.alma.1")
	setStrings(family+"NAME", "/unrelated", "/unrelated", "/unrelated", "/unrelated", "/etc/systemd/system", "/opt/syswarden")
	setStrings(family+"VERSION", "", "", "", "", "", "")
	setStrings(family+"SCRIPTS", "unused", "unused", "unused", "unused", script)
	setStrings(family+"SCRIPTPROG", "/bin/sh", "/bin/sh", "/bin/sh", "/bin/sh", "/bin/sh")
	setNumbers(family+"FLAGS", 1<<18, 1<<18, 1<<18, 1<<18, 1<<18, 1<<18)
	setNumbers(family+"INDEX", 0, 1, 2, 3, 4, 4)
	setNumbers(family+"PRIORITIES", 1, 1, 1, 1, 10000)
	tags[family+"SCRIPTFLAGS"] = nativeRPMQueryTag{Kind: "numbers"}
	slices.Reverse(plan.rpmState.Headers)
	plan.rpmState.Reasons = diagnosticRPMSystemd + "\tdependency\n" + originalReasons
	for _, tc := range []struct{ body, want string }{
		{script, "source post-uninstall system-restart (1)"},
		{script + "\n# changed script", "unclassified scripts (1)"},
	} {
		setStrings(family+"SCRIPTS", "unused", "unused", "unused", "unused", tc.body)
		nativeRPMConsumerSeal(t, plan.rpmState)
		root, _, _, err := openAdmittedNativeUpdateRoot(t.Context(), func(context.Context) (string, string, error) {
			return baseNativePackageName, packageFormatRPM, nil
		}, func(bool) (*pinnedServiceDirectory, error) {
			t.Fatal("trigger review opened the durable journal")
			return nil, nil
		}, func(ctx context.Context) error {
			return classifyNativeRPMBasePreflight(ctx, plan, plan.rpmState)
		})
		var refusal *nativeRPMFileTriggerRefusal
		if root != nil || !errors.Is(err, errNativeUpdateRPMUnavailable) || !errors.As(err, &refusal) || len(refusal.Triggers) != 1 {
			t.Fatalf("cooperative review lost the native trigger refusal: %v", err)
		}
		want := "Archive review found " + tc.want + ". The first prefix has no source archive match in 1 of 1 transaction post-uninstall groups."
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "/opt/syswarden") || strings.Contains(err.Error(), "systemd-update-helper") {
			t.Fatalf("unexpected operator diagnostic: %v", err)
		}
	}
}

func TestNativeRPMTriggerDiagnosticSeparatesArchiveRolesAndScriptRequests(t *testing.T) {
	groups := []nativeRPMFileTrigger{
		{Owner: diagnosticRPMGLibC, Index: 0, Sense: 1 << 16, InputRole: "candidate", Interpreter: "<lua>", ScriptSHA256: diagnosticRPMLDConfigSHA, Priority: 2000000},
		{Owner: diagnosticRPMGLibC, Index: 1, Sense: 1 << 18, InputRole: "source", Interpreter: "<lua>", ScriptSHA256: diagnosticRPMLDConfigSHA, Priority: 2000000},
		{Owner: diagnosticRPMSystemd, Index: 0, Sense: 1 << 16, InputRole: "candidate", Interpreter: "/bin/sh", ScriptSHA256: "b44bdee29a0913a9f8e3f94656f495cad16faf49f2751e998d0e6c8fdf3b4eb8", Priority: 900900},
		{Owner: diagnosticRPMSystemd, Index: 2, Sense: 1 << 18, InputRole: "source", Interpreter: "/bin/sh", ScriptSHA256: "db0a25eff7cd64a3eed8b925d537e158ededf84e525c9399ad8efcf5a415502e", Priority: 1000100},
		{Owner: diagnosticRPMSystemd, Index: 4, Sense: 1 << 18, InputRole: "source", Interpreter: "/bin/sh", ScriptSHA256: "e3ec2e5dae7a7a8ab859384036abfc3ca6df6adb4683c076df167fce8db449f2", Priority: 10000},
	}
	for i := range groups {
		g := &groups[i]
		g.Family, g.PriorityPresent = "TRANSFILETRIGGER", true
		g.Prefixes = []nativeRPMFileTriggerPrefix{{Path: "/local-example"}, {Path: "/second-prefix", Source: true, Candidate: true}}
		if g.Sense == 1<<18 {
			g.PostUnQueueInput = &nativeRPMPostUnQueueInput{FirstPrefix: "/local-example", EarlierIndicesPresent: true}
		}
	}
	otherRole := groups[0]
	otherRole.Prefixes = []nativeRPMFileTriggerPrefix{{Path: "/local-example", Source: true}}
	unknown := groups[2]
	unknown.Interpreter = "/local-example"
	groups = append(groups, otherRole, unknown)
	want := "package paths overlap an unreviewed installed RPM trigger. Archive review found candidate install ldconfig (1), source post-uninstall ldconfig (1), candidate install system-reload-restart (1), source post-uninstall system-reload (1), source post-uninstall system-restart (1), unclassified scripts (1), overlap only on the opposite archive role (1). The first prefix has no source archive match in 3 of 3 transaction post-uninstall groups. Trigger execution and its effects remain unverified."
	r := &nativeRPMFileTriggerRefusal{Triggers: groups}
	if got := r.Error(); got != want {
		t.Fatal(got)
	}
	slices.Reverse(groups)
	if got := r.Error(); got != want {
		t.Fatal("header ordering changed the operator diagnostic", got)
	}
	for _, tc := range []struct {
		name   string
		change func(*nativeRPMFileTrigger)
	}{
		{"owner release", func(g *nativeRPMFileTrigger) { g.Owner += ".local" }},
		{"family", func(g *nativeRPMFileTrigger) { g.Family = "FILETRIGGER" }},
		{"index", func(g *nativeRPMFileTrigger) { g.Index++ }},
		{"sense", func(g *nativeRPMFileTrigger) { g.Sense = 1 << 17 }},
		{"priority", func(g *nativeRPMFileTrigger) { g.Priority++ }},
		{"absent priority", func(g *nativeRPMFileTrigger) { g.PriorityPresent = false }},
		{"script flags", func(g *nativeRPMFileTrigger) { g.ScriptFlagsPresent = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := otherRole
			g.Prefixes = []nativeRPMFileTriggerPrefix{{Candidate: true}}
			tc.change(&g)
			message := (&nativeRPMFileTriggerRefusal{Triggers: []nativeRPMFileTrigger{g}}).Error()
			if !strings.Contains(message, "unclassified scripts (1)") || strings.Contains(message, "ldconfig") {
				t.Fatal(message)
			}
		})
	}
}
