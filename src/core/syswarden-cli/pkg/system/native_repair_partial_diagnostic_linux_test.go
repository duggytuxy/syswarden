//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"syswarden-cli/config"
)

func TestNativeRepairPartialFilesCompareTheRegisteredOriginal(t *testing.T) {
	source := nativeRepairContractFixture().Source
	var list strings.Builder
	for _, member := range source.Origin.Artifact.Archive.Members {
		list.WriteString("/" + member.Path + "\n")
	}
	expected := source.Observation
	for _, tc := range []struct{ name, message string }{
		{"original", "Both observations matched"},
		{"extra registered file", "registered dpkg path outside"},
		{"missing registered file", "omits an authenticated archive member"},
		{"query failed", "query unavailable"},
		{"changed file bytes", "modified immutable payload bytes"},
		{"payload generation", "payload generations"},
		{"scripts", "maintainer script contents"},
		{"ancestry", "payload ancestry and attributes"},
		{"between observations", "changed during inspection"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowCapture := true
			read := func(_ context.Context, exe string, args ...string) ([]byte, error) {
				if exe != "/usr/bin/dpkg-query" || !reflect.DeepEqual(args, []string{"--admindir=/var/lib/dpkg", "--listfiles", source.PackageName}) {
					t.Fatal("unexpected package operation", exe, args)
				}
				switch tc.name {
				case "extra registered file":
					allowCapture = false
					return []byte(list.String() + "/etc/administrator-owned\n"), nil
				case "missing registered file":
					allowCapture = false
					return []byte("/.\n"), nil
				case "query failed":
					allowCapture = false
					return nil, errors.New("query unavailable")
				}
				return []byte(list.String()), nil
			}
			captures := 0
			capture := func(_ context.Context, inputs *nativePayloadObservationInputs, after bool) (string, string, string, error) {
				captures++
				if !allowCapture || after || inputs.Format != packageFormatDEB || inputs.PackageName != source.PackageName ||
					inputs.Source.Artifact.SHA256 != source.Origin.Artifact.Artifact.SHA256 {
					t.Fatal("capture used a different generation")
				}
				payload, scripts, metadata := expected.SourcePayloadSHA256, expected.NativeScriptsSHA256, expected.PayloadMetadataSHA256
				changed := strings.Repeat("b", 64)
				switch tc.name {
				case "changed file bytes":
					return "", "", "", errors.New("modified immutable payload bytes")
				case "payload generation":
					payload = changed
				case "scripts":
					scripts = changed
				case "ancestry":
					metadata = changed
				case "between observations":
					if captures == 2 {
						scripts = changed
					}
				}
				return payload, scripts, metadata, nil
			}
			first := observeNativeRepairPartialFiles(t.Context(), source, read, capture)
			last := observeNativeRepairPartialFiles(t.Context(), source, read, capture)
			description, matched := first.compare(last, expected)
			if !strings.Contains(description, tc.message) || matched != (tc.name == "original") {
				t.Fatal("wrong installed-file diagnosis", description)
			}
		})
	}
}

func repairPartialFixtureJSON(t *testing.T, v any) []byte {
	t.Helper()
	out, err := apkExecutionJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func repairPartialFixture(t *testing.T) (string, nativeRepairExecution, nativeRepairRegistration, nativeRepairPartialWitness) {
	t.Helper()
	e := nativeRepairContractFixture()
	sum := apkTransitionDigest(repairPartialFixtureJSON(t, e))
	reg := e.Registration
	reg.Flag, reg.State = "reinstreq", "half-configured"
	image := e.Source.Tool.Executable
	image.Identity.Mode = 0100700
	image.Identity.Inode = 120
	manager := apkNativeProcess{PID: 60, ParentPID: e.Source.Tool.PID, Start: 40, Executable: e.NativeManager}
	caller := apkNativeProcess{PID: 62, ParentPID: manager.PID, Start: 41, Executable: image}
	w := nativeRepairPartialWitness{output: []byte("native operation interrupted\n")}
	gate, err := nativeRepairGate(sum)
	if err != nil {
		t.Fatal(err)
	}
	approval := nativeRepairApproval{"syswarden-native-repair-approval/v1", sum, nativeRepairApprovalPurpose}
	w.armed = nativeRepairArmed{Schema: nativeRepairHandoffSchema, ExecutionSHA256: sum, ApprovalSHA256: apkTransitionDigest(repairPartialFixtureJSON(t, approval)), Coordinator: e.Source.Tool, Helper: image,
		Dispatcher: apkTransitionHostEntry{Path: "active-hook", Content: gate, Identity: apkTransitionIdentity{Device: 1, Inode: 121, Mode: 0100700, Links: 1, Size: int64(len(gate))}},
		Socket:     apkTransitionIdentity{Device: 1, Inode: 122, Mode: 0140600, Links: 1}}
	w.started = nativeRepairStarted{Schema: "syswarden-native-repair-started/v1", ExecutionSHA256: sum, Native: manager}
	w.armedRaw = repairPartialFixtureJSON(t, w.armed)
	handoff := apkTransitionDigest(w.armedRaw)
	w.ack = nativeRepairAcknowledgment{Schema: "syswarden-native-repair-acknowledgment/v1", ExecutionSHA256: sum, ArmedSHA256: handoff, Sequence: 1, Phase: "pre-remove", PreviousSHA256: handoff, Native: manager, Helper: caller}
	w.failure = nativeRepairNativeResult{Schema: "syswarden-native-repair-result/v1", ExecutionSHA256: sum, Native: manager, ExitCode: -1, OutputSHA256: apkTransitionDigest(w.output), LastAckSHA256: apkTransitionDigest(repairPartialFixtureJSON(t, w.ack))}
	w.startedRaw = repairPartialFixtureJSON(t, w.started)
	w.ackRaw = repairPartialFixtureJSON(t, w.ack)
	w.failureRaw = repairPartialFixtureJSON(t, w.failure)
	return sum, e, reg, w
}

func TestNativeRepairPartialDiagnosticRecords(t *testing.T) {
	tests := []string{"original", "different-execution", "different-package", "different-version", "different-architecture", "hold", "fully-configured", "ordinary-error-flag", "different-archive", "different-update", "positive", "pre-remove-generation", "failed-exit-generation", "different-exit", "changed-output", "empty-output", "different-result-parent", "different-last-ack", "different-phase", "different-sequence", "different-predecessor", "different-handoff", "different-ack-parent", "different-helper-parent", "different-helper-image", "different-helper-start", "different-manager-image", "different-manager-parent", "noncanonical"}
	other := strings.Repeat("d", 64)
	for _, scenario := range tests {
		t.Run(scenario, func(t *testing.T) {
			sum, e, reg, w := repairPartialFixture(t)
			switch scenario {
			case "different-execution":
				sum = other
			case "different-package":
				reg.Name = "syswarden"
			case "different-version":
				reg.Version = "5.00.2"
			case "different-architecture":
				reg.Architecture = "unknown"
			case "hold":
				reg.Selection = "hold"
			case "fully-configured":
				reg.State = "installed"
			case "ordinary-error-flag":
				reg.Flag = "ok"
			case "different-archive":
				e.Source.Origin.Artifact.Artifact.SHA256 = other
			case "different-update":
				e.Source.Origin.UpdateExecutionSHA256 = other
			case "positive":
				w.failure.Completed = true
			case "pre-remove-generation":
				w.ack.Receipt = &config.DEBRepairGenerationReceipt{}
			case "failed-exit-generation":
				w.failure.Receipt = &config.DEBRepairGenerationReceipt{}
			case "different-exit":
				w.failure.ExitCode = 1
			case "changed-output":
				w.output[0] = 'X'
			case "empty-output":
				w.output = nil
				w.failure.OutputSHA256 = apkTransitionDigest(nil)
			case "different-result-parent":
				w.failure.Native.ParentPID++
			case "different-last-ack":
				w.failure.LastAckSHA256 = other
			case "different-phase":
				w.ack.Phase = "pre-install"
			case "different-sequence":
				w.ack.Sequence++
			case "different-predecessor":
				w.ack.PreviousSHA256 = other
			case "different-handoff":
				w.ack.ArmedSHA256 = other
			case "different-ack-parent":
				w.ack.Native.ParentPID++
			case "different-helper-parent":
				w.ack.Helper.ParentPID++
			case "different-helper-image":
				w.ack.Helper.Executable.Identity.Inode++
			case "different-helper-start":
				w.ack.Helper.Start = w.started.Native.Start - 1
			case "different-manager-image":
				w.started.Native.Executable.Identity.Inode++
			case "different-manager-parent":
				w.started.Native.ParentPID++
			}
			w.startedRaw = repairPartialFixtureJSON(t, w.started)
			w.ackRaw = repairPartialFixtureJSON(t, w.ack)
			if scenario != "different-last-ack" {
				w.failure.LastAckSHA256 = apkTransitionDigest(w.ackRaw)
			}
			w.failureRaw = repairPartialFixtureJSON(t, w.failure)
			if scenario == "noncanonical" {
				w.startedRaw = bytes.Replace(w.startedRaw, []byte("{"), []byte("{ "), 1)
			}
			got, err := classifyNativeRepairPartial(sum, e, reg, w)
			if scenario == "original" {
				if err != nil || got.ExecutionSHA256 != sum || got.ArchiveSHA256 != e.Source.Origin.Artifact.Artifact.SHA256 || got.Registration != reg || got.PreRemoveSHA256 != apkTransitionDigest(w.ackRaw) || got.FailedResultSHA256 != apkTransitionDigest(w.failureRaw) {
					t.Fatalf("original partial evidence was not described: %+v, %v", got, err)
				}
			} else if err == nil || got != (nativeRepairPartialDiagnostic{}) {
				t.Fatalf("unexpected partial observation: %+v, %v", got, err)
			}
		})
	}
}

func TestNativeRepairPartialDiagnosticInventory(t *testing.T) {
	for _, scenario := range []string{"exact", "missing-pre-remove", "second-callback", "terminal", "recovery-approval", "same-content-new-inode"} {
		t.Run(scenario, func(t *testing.T) {
			d := nativeRepairTestDirectory(t)
			for _, name := range nativeRepairPartialNames {
				if err := d.root.WriteFile(name, []byte(name), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := captureNativeRepairPartialNames(d)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "missing-pre-remove":
				err = d.root.Remove("native-hook-pre-remove.json")
			case "second-callback":
				err = d.root.WriteFile("native-hook-pre-install.json", nil, 0600)
			case "terminal":
				err = d.root.WriteFile("terminal-closed.json", nil, 0600)
			case "recovery-approval":
				err = d.root.WriteFile("recovery-approval.json", nil, 0600)
			case "same-content-new-inode":
				const name = "native-hook-pre-remove.json"
				if err = d.root.WriteFile("replacement", []byte(name), 0600); err == nil {
					err = d.root.Rename("replacement", name)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			after, err := captureNativeRepairPartialNames(d)
			switch scenario {
			case "exact":
				if err != nil || before != after {
					t.Fatalf("unchanged names drifted: %v", err)
				}
			case "same-content-new-inode":
				if err != nil || before == after {
					t.Fatalf("same-content generation was indistinguishable: %v", err)
				}
			default:
				if err == nil {
					t.Fatal("journal with another inventory was accepted")
				}
			}
		})
	}
}

func TestNativeRepairPartialCheckpointPreparationUsesClosedUpdate(t *testing.T) {
	digest, execution, registration, witness := repairPartialFixture(t)
	got, err := classifyNativeRepairPartial(digest, execution, registration, witness)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Error(), "--origin-update") {
		t.Fatal("an unobserved installation suggested checkpoint preparation")
	}
	got.CheckpointOrigin = execution.Source.Origin.UpdateExecutionSHA256
	command := "syswarden repair native prepare --mode active --origin-update " + got.CheckpointOrigin
	if !strings.Contains(got.Error(), command) || strings.Contains(got.Error(), "native apply") || got.CheckpointOrigin == digest {
		t.Fatal("checkpoint preparation must refer to the closed update and require fresh execution review", got)
	}
}

func TestNativeRepairPartialDiagnosticCannotAuthorizeRecovery(t *testing.T) {
	for _, approval := range []string{"", strings.Repeat("f", 64)} {
		f := newNativeRepairRecoveryControllerFixture(t)
		for _, name := range nativeRepairPartialNames[2:] {
			if err := f.directory.root.WriteFile(name, []byte("retained test entry"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		before := nativeRepairControllerFiles(t, f.directory.file.Name())
		unrelated, err := os.Stat(f.unrelated)
		if err != nil {
			t.Fatal(err)
		}
		digest, plan, registration, witness := repairPartialFixture(t)
		const divergent = "The current payload generations differ from the original repair evidence."
		f.control.inspectPartial = func() (nativeRepairPartialDiagnostic, error) {
			diagnosis, err := classifyNativeRepairPartial(digest, plan, registration, witness)
			diagnosis.InstalledFiles = divergent
			return diagnosis, err
		}
		review, err := f.run(t.Context(), approval)
		var diagnostic nativeRepairPartialDiagnostic
		if review != nil || !errors.As(err, &diagnostic) || diagnostic.ExecutionSHA256 != f.digest ||
			!strings.Contains(err.Error(), "install reinstreq half-configured") ||
			!strings.Contains(err.Error(), diagnostic.ArchiveSHA256) || !strings.Contains(err.Error(), divergent) || strings.Contains(err.Error(), "--origin-update") || len(f.calls) != 0 {
			t.Fatal("interrupted recovery did not return its exact read-only diagnosis", review, err, f.calls)
		}
		if !reflect.DeepEqual(before, nativeRepairControllerFiles(t, f.directory.file.Name())) {
			t.Fatal("interrupted recovery changed its evidence")
		}
		f.assertPreserved(t, before, unrelated)
		cause := errors.New("partial observation changed")
		f.control.inspectPartial = func() (nativeRepairPartialDiagnostic, error) { return nativeRepairPartialDiagnostic{}, cause }
		review, err = f.run(t.Context(), approval)
		if review != nil || !errors.Is(err, cause) || errors.As(err, &diagnostic) || len(f.calls) != 0 {
			t.Fatal("failed inspection exposed an unverified diagnosis", review, err, f.calls)
		}
		f.assertPreserved(t, before, unrelated)
	}
}
