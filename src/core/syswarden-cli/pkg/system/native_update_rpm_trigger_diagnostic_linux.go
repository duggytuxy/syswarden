//go:build linux

package system

import (
	"errors"
	"fmt"
	"strings"
)

// These tuples identify the script bodies and invocation metadata read from
// AlmaLinux 10.2 distribution headers. They describe requests made by a script.
// They do not authenticate the installed helper or authorize a transaction.
const (
	diagnosticRPMSystemd     = "systemd\t0\t257\t23.el10_2.2.alma.1\tx86_64"
	diagnosticRPMGLibC       = "glibc-common\t0\t2.39\t128.el10_2.alma.1\tx86_64"
	diagnosticRPMLDConfigSHA = "bd3cdca8e072b9564218d207ee879361b99701ab93b37a4efdcd3b38f7f18ae6"
)

type nativeRPMTriggerScriptDiagnostic struct {
	owner       string
	index       int
	sense       uint64
	priority    uint64
	interpreter string
	scriptSHA   string
	label       string
}

var nativeRPMTriggerScriptDiagnostics = [...]nativeRPMTriggerScriptDiagnostic{
	{diagnosticRPMGLibC, 0, 1 << 16, 2000000, "<lua>", diagnosticRPMLDConfigSHA, "candidate install ldconfig"},
	{diagnosticRPMGLibC, 1, 1 << 18, 2000000, "<lua>", diagnosticRPMLDConfigSHA, "source post-uninstall ldconfig"},
	{diagnosticRPMSystemd, 0, 1 << 16, 900900, "/bin/sh", "b44bdee29a0913a9f8e3f94656f495cad16faf49f2751e998d0e6c8fdf3b4eb8", "candidate install system-reload-restart"},
	{diagnosticRPMSystemd, 2, 1 << 18, 1000100, "/bin/sh", "db0a25eff7cd64a3eed8b925d537e158ededf84e525c9399ad8efcf5a415502e", "source post-uninstall system-reload"},
	{diagnosticRPMSystemd, 4, 1 << 18, 10000, "/bin/sh", "e3ec2e5dae7a7a8ab859384036abfc3ca6df6adb4683c076df167fce8db449f2", "source post-uninstall system-restart"},
}

func (d nativeRPMTriggerScriptDiagnostic) matches(g nativeRPMFileTrigger) bool {
	return g.Family == "TRANSFILETRIGGER" && g.Owner == d.owner && g.Index == d.index &&
		g.Sense == d.sense && g.PriorityPresent && g.Priority == d.priority && !g.ScriptFlagsPresent &&
		g.Interpreter == d.interpreter && g.ScriptSHA256 == d.scriptSHA
}

// The stopped AlmaLinux profile additionally verifies the vendor signatures
// over these exact package headers. This check covers potential invocations;
// librpm decides which queued file triggers actually run during a transaction.
func checkRPMRescueVendorTriggerGroups(groups []nativeRPMFileTrigger) error {
	if len(groups) != len(nativeRPMTriggerScriptDiagnostics) {
		return errors.New("the stopped RPM trigger group set is outside the qualified vendor profile")
	}
	var seen [len(nativeRPMTriggerScriptDiagnostics)]bool
	for _, group := range groups {
		role := "source"
		if group.Sense == 1<<16 {
			role = "candidate"
		}
		roleOverlap := false
		for _, prefix := range group.Prefixes {
			roleOverlap = roleOverlap || role == "source" && prefix.Source || role == "candidate" && prefix.Candidate
		}
		found := false
		for index, profile := range nativeRPMTriggerScriptDiagnostics {
			if profile.matches(group) && group.InputRole == role && roleOverlap && !seen[index] {
				seen[index] = true
				found = true
				break
			}
		}
		if !found {
			return errors.New("the stopped RPM trigger group is unexpected or duplicated")
		}
	}
	return nil
}

func (r *nativeRPMFileTriggerRefusal) Error() string {
	const refusal = "package paths overlap an unreviewed installed RPM trigger"
	var counts [len(nativeRPMTriggerScriptDiagnostics)]int
	var other, otherRoleOnly, postUn, firstMiss int
	for _, g := range r.Triggers {
		if queue := g.PostUnQueueInput; queue != nil {
			postUn++
			if !queue.SourceArchiveMatches {
				firstMiss++
			}
		}
		roleOverlap := false
		for _, p := range g.Prefixes {
			if (g.InputRole == "candidate" && p.Candidate) || (g.InputRole == "source" && p.Source) {
				roleOverlap = true
				break
			}
		}
		if !roleOverlap {
			otherRoleOnly++
			continue
		}
		classified := false
		for i, d := range nativeRPMTriggerScriptDiagnostics {
			if d.matches(g) {
				counts[i]++
				classified = true
				break
			}
		}
		if !classified {
			other++
		}
	}
	var groups []string
	for i, n := range counts {
		if n != 0 {
			groups = append(groups, fmt.Sprintf("%s (%d)", nativeRPMTriggerScriptDiagnostics[i].label, n))
		}
	}
	if other != 0 {
		groups = append(groups, fmt.Sprintf("unclassified scripts (%d)", other))
	}
	if otherRoleOnly != 0 {
		groups = append(groups, fmt.Sprintf("overlap only on the opposite archive role (%d)", otherRoleOnly))
	}
	if len(groups) == 0 {
		return refusal
	}
	message := refusal + ". Archive review found " + strings.Join(groups, ", ") + "."
	if postUn != 0 {
		message += fmt.Sprintf(" The first prefix has no source archive match in %d of %d transaction post-uninstall groups.", firstMiss, postUn)
	}
	return message + " Trigger execution and its effects remain unverified."
}
