//go:build linux

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Rewrite the terminal index so the digests of all mutated records still agree.
func nativeDebtMutateHandoff(t *testing.T, dir, change string) {
	t.Helper()
	read := func(name string, value any) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- Test-owned fixture with fixed record names.
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, value); err != nil {
			t.Fatal(err)
		}
	}
	var closed nativeDebtClosure
	read("terminal-closed.json", &closed)
	write := func(name string, value any) {
		t.Helper()
		raw := apkDebtTestJSON(t, value)
		apkDebtTestWrite(t, dir, name, raw)
		closed.Records[name] = nativeDebtDigest(raw)
	}
	const phaseFile = "native-hook-post-install.json"
	switch change {
	case "missing-phase":
		if err := os.Remove(filepath.Join(dir, phaseFile)); err != nil {
			t.Fatal(err)
		}
		delete(closed.Records, phaseFile)
	case "extra-phase":
		apkDebtTestWrite(t, dir, "native-hook-post-remove.json", []byte("{}\n"))
	case "generic-records":
		for _, name := range []string{"armed.json", "native-started.json", phaseFile, "native-hook-pre-install.json"} {
			write(name, json.RawMessage(`{"witness":true}`))
		}
	case "generic-start":
		write("native-started.json", json.RawMessage(`{"witness":true}`))
	case "approval":
		var approval nativeRepairDebtApproval
		read("execution-approval.json", &approval)
		approval.Purpose = "unreviewed"
		write("execution-approval.json", approval)
	case "gate", "transport", "armed-approval":
		var armed nativeRepairDebtArmed
		read("armed.json", &armed)
		switch change {
		case "gate":
			armed.Dispatcher.Content = []byte("changed\n")
		case "transport":
			armed.Socket.Inode = 0
		case "armed-approval":
			armed.ApprovalSHA256 = closed.ExecutionSHA256
		}
		write("armed.json", armed)
	case "missing-log":
		if err := os.Remove(filepath.Join(dir, "native-output.log")); err != nil {
			t.Fatal(err)
		}
	case "other-log":
		apkDebtTestWrite(t, dir, "native-output.log", []byte("different diagnostics\n"))
	case "active-socket":
		apkDebtTestWrite(t, dir, "native-handoff.sock", []byte("open custody\n"))
	case "helper-bytes":
		apkDebtTestWrite(t, dir, "candidate-helper", []byte("different program\n"))
	case "start-parent":
		var started nativeRepairDebtStarted
		read("native-started.json", &started)
		started.Native.ParentPID++
		write("native-started.json", started)
	case "result-process", "result-output", "empty-output":
		var result nativeDebtUpdateResult
		read("native-result.json", &result)
		switch change {
		case "result-process":
			result.Native.Start++
		case "result-output":
			result.OutputSHA256 = closed.ExecutionSHA256
		case "empty-output":
			result.OutputSHA256 = nativeDebtDigest(nil)
			apkDebtTestWrite(t, dir, "native-output.log", nil)
		}
		write("native-result.json", result)
	default:
		var ack, previous apkDebtNativeHookAcknowledgment
		read(phaseFile, &ack)
		read("native-hook-pre-install.json", &previous)
		switch change {
		case "substitute-phase":
			ack = previous
		case "foreign-execution":
			ack.Request.PlanSHA256 = closed.Records["armed.json"]
		case "foreign-handoff":
			ack.Request.HandoffSHA256 = closed.ExecutionSHA256
		case "continue":
			ack.Request.Status = "continue"
		case "database":
			ack.DatabaseSHA256 = closed.ExecutionSHA256
		case "phase-manager":
			ack.Native.Executable.Identity.Inode++
		case "phase-helper":
			ack.Helper.Executable.Identity.Inode++
		case "foreign-parent":
			ack.Helper.ParentPID = ack.Native.ParentPID
		case "earlier-phase":
			ack.Helper.Start = previous.Helper.Start - 1
		case "reused-helper":
			ack.Helper = previous.Helper
		case "same-tick":
			ack.Helper.Start = previous.Helper.Start
		default:
			t.Fatal("unknown handoff fixture change", change)
		}
		write(phaseFile, ack)
	}
	apkDebtTestWrite(t, dir, "terminal-closed.json", apkDebtTestJSON(t, closed))
}

func TestNativeUpdateDebtChecksOriginalHandoffWithConsistentClosureHashes(t *testing.T) {
	const contract = "source-and-candidate-bound-native-preservation-deb-post-invoke-v1"
	for _, change := range []string{"complete", "same-tick", "empty-output", "substitute-phase", "missing-phase", "extra-phase", "generic-records", "generic-start", "approval", "armed-approval", "gate", "transport", "active-socket", "missing-log", "other-log", "helper-bytes", "start-parent", "result-process", "result-output", "foreign-execution", "foreign-handoff", "continue", "database", "phase-manager", "phase-helper", "foreign-parent", "earlier-phase", "reused-helper"} {
		t.Run(change, func(t *testing.T) {
			root, dir := nativeClosedFencedDebtFixture(t, contract, "deb", "inactive", "syswarden-base", "")
			if change != "complete" {
				nativeDebtMutateHandoff(t, dir, change)
			}
			err := verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			allowed := change == "complete" || change == "same-tick" || change == "empty-output"
			if (err == nil) != allowed {
				t.Fatal("incorrect native update handoff admission", err)
			}
		})
	}
}
