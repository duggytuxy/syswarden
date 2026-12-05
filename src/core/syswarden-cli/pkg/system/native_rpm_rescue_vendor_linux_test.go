//go:build linux

package system

import "testing"

func TestRPMRescueVendorTriggerGroups(t *testing.T) {
	var groups []nativeRPMFileTrigger
	for _, script := range nativeRPMTriggerScriptDiagnostics {
		role := "source"
		if script.sense == 1<<16 {
			role = "candidate"
		}
		groups = append(groups, nativeRPMFileTrigger{
			Owner: script.owner, Family: "TRANSFILETRIGGER", Index: script.index, Sense: script.sense,
			PriorityPresent: true, Priority: script.priority, InputRole: role, Interpreter: script.interpreter,
			ScriptSHA256: script.scriptSHA, Prefixes: []nativeRPMFileTriggerPrefix{{Path: "/usr", Source: true, Candidate: true}},
		})
	}
	if err := checkRPMRescueVendorTriggerGroups(groups); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func([]nativeRPMFileTrigger){
		"duplicate":        func(g []nativeRPMFileTrigger) { g[1] = g[0] },
		"external owner":   func(g []nativeRPMFileTrigger) { g[0].Owner = "other" },
		"changed script":   func(g []nativeRPMFileTrigger) { g[0].ScriptSHA256 = g[2].ScriptSHA256 },
		"opposite input":   func(g []nativeRPMFileTrigger) { g[0].InputRole = "source" },
		"no archive input": func(g []nativeRPMFileTrigger) { g[0].Prefixes = nil },
	} {
		t.Run(name, func(t *testing.T) {
			mutated := append([]nativeRPMFileTrigger(nil), groups...)
			change(mutated)
			if err := checkRPMRescueVendorTriggerGroups(mutated); err == nil {
				t.Fatal("the stopped review accepted a changed trigger set")
			}
		})
	}
	if err := checkRPMRescueVendorTriggerGroups(groups[1:]); err == nil {
		t.Fatal("the stopped review accepted an incomplete trigger set")
	}
}
