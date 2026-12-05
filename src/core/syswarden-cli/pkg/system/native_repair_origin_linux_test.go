//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeRepairClosedFixture(t *testing.T) (*pinnedServiceDirectory, string, nativeUpdateExecution) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("protected retained native helper fixture requires root")
	}
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	d, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := closeAPKExecutionDirectory(d); err != nil {
			t.Error(err)
		}
	})
	helper := []byte("authenticated fixture helper\n")
	if err := os.WriteFile(filepath.Join(path, nativeUpdateHelper), helper, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	sum := strings.Repeat("a", 64)
	observed := nativeUpdateObservation{HostSHA256: sum, AdministratorSHA256: sum, PackagesSHA256: sum, ReasonsSHA256: sum, SourcePayloadSHA256: sum, PayloadMetadataSHA256: sum, NativeScriptsSHA256: sum}
	execution := nativeUpdateExecution{Schema: "syswarden-native-update-execution/v1", PreparationSHA256: sum, Mode: "inactive", PackageName: "syswarden-base", Format: packageFormatDEB, SourceContract: nativeUpdateProtocol, Original: observed, SourceArtifactSHA256: sum, CandidateArtifactSHA256: strings.Repeat("b", 64), CandidateCLISHA256: apkTransitionDigest(helper), RuntimeActivationPending: true}
	raw, err := apkExecutionJSON(execution)
	if err != nil {
		t.Fatal(err)
	}
	digest := apkTransitionDigest(raw)
	write := func(name string, value any) {
		t.Helper()
		if err := nativeUpdateWrite(d, name, value); err != nil {
			t.Fatal(err)
		}
	}
	write("execution-plan.json", execution)
	approval := nativeUpdateApproval{"syswarden-native-update-approval/v1", digest, "explicit-native-payload-execution"}
	write("execution-approval.json", approval)
	approvalRaw, err := apkExecutionJSON(approval)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := nativeUpdateHelperIdentity(d, execution.CandidateCLISHA256)
	if err != nil {
		t.Fatal(err)
	}
	// A live numeric PID with a historical start models later PID reuse. History
	// may authenticate it, but actual apply/recovery must still refuse it.
	original := apkNativeProcess{PID: os.Getpid(), Start: 1}
	armed := nativeUpdateArmed{Schema: nativeUpdateHandoffSchema, ExecutionSHA256: digest, ApprovalSHA256: apkTransitionDigest(approvalRaw), Coordinator: original, Helper: identity}
	write("armed.json", armed)
	armedRaw, err := apkExecutionJSON(armed)
	if err != nil {
		t.Fatal(err)
	}
	write("native-started.json", nativeUpdateStarted{"syswarden-native-update-started/v1", digest, original})
	output := []byte("exact positive native completion\n")
	if err := writeAPKTransitionBytes(d, "native-output.log", output); err != nil {
		t.Fatal(err)
	}
	write("native-result.json", nativeUpdateNativeResult{"syswarden-native-update-result/v1", digest, original, 0, true, apkTransitionDigest(output)})
	phases, err := nativeUpdatePhases(execution.Format, execution.SourceContract)
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range phases {
		write("native-hook-"+phase+".json", apkNativeHookAcknowledgment{Request: apkNativeHookPacket{nativeUpdateHandoffSchema, digest, apkTransitionDigest(armedRaw), phase, "request"}, Native: original, Helper: apkNativeProcess{PID: os.Getpid(), Start: 2, Executable: identity}})
	}
	write("observed.json", observed)
	write("resources-closed.json", nativeUpdateResourcesClosed{"syswarden-native-update-resources-closed/v1", digest, true, true, true})
	names, err := nativeUpdateTerminalRecords(execution)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]string{}
	for _, name := range names {
		raw, err := readAPKTransitionBytes(d, name, 16<<20)
		if err != nil {
			t.Fatal(err)
		}
		records[name] = apkTransitionDigest(raw)
	}
	write("terminal-closed.json", nativeUpdateTerminalClosed{"syswarden-native-update-closed/v1", digest, execution.Mode, true, records})
	return d, digest, execution
}

func TestNativeRepairOriginHistoricalPIDDoesNotWeakenLiveRecovery(t *testing.T) {
	d, digest, execution := nativeRepairClosedFixture(t)
	if _, err := inspectNativeRepairClosedOrigin(t.Context(), d, digest, execution); err != nil {
		t.Fatal("positive closed history rejected", err)
	}
	if _, _, _, err := inspectNativeUpdatePositive(t.Context(), d, digest, execution); err == nil {
		t.Fatal("historical origin weakened live process absence")
	}
	var armed nativeUpdateArmed
	if _, err := nativeUpdateRead(d, "armed.json", &armed); err != nil {
		t.Fatal(err)
	}
	if err := nativeUpdateValidateAuthority(d, digest, armed, false); err == nil || !strings.Contains(err.Error(), "completed or recovery execution") {
		t.Fatal("terminal origin did not reach the existing non-replay boundary", err)
	}
}

func TestNativeRepairOriginRejectsNonterminalForgedAndForeignEvidence(t *testing.T) {
	for _, state := range []string{"missing-closure", "foreign-closure", "missing-witness", "extra-witness", "resources", "result", "native-process", "started-process", "helper-binding", "retained-helper", "callback", "output", "observed", "transport", "wrong-execution"} {
		t.Run(state, func(t *testing.T) {
			d, digest, execution := nativeRepairClosedFixture(t)
			// Rebind altered record hashes in the closure, proving that a self-consistent
			// positive-looking marker cannot replace the actual semantic consumer.
			changed := ""
			write := func(name string, value any) {
				t.Helper()
				raw, err := apkExecutionJSON(value)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(d.file.Name(), name), raw, 0600); err != nil {
					t.Fatal(err)
				}
				changed = name
			}
			switch state {
			case "missing-closure":
				if err := d.root.Remove("terminal-closed.json"); err != nil {
					t.Fatal(err)
				}
			case "foreign-closure":
				var value nativeUpdateTerminalClosed
				if _, err := nativeUpdateRead(d, "terminal-closed.json", &value); err != nil {
					t.Fatal(err)
				}
				value.ExecutionSHA256 = strings.Repeat("f", 64)
				write("terminal-closed.json", value)
				changed = ""
			case "missing-witness", "extra-witness":
				var value nativeUpdateTerminalClosed
				if _, err := nativeUpdateRead(d, "terminal-closed.json", &value); err != nil {
					t.Fatal(err)
				}
				if state == "missing-witness" {
					delete(value.Records, "native-hook-pre-remove.json")
				} else {
					value.Records["foreign-positive.json"] = strings.Repeat("a", 64)
				}
				write("terminal-closed.json", value)
				changed = ""
			case "native-process":
				var value nativeUpdateNativeResult
				if _, err := nativeUpdateRead(d, "native-result.json", &value); err != nil {
					t.Fatal(err)
				}
				value.Native.Start++
				write("native-result.json", value)
			case "started-process":
				var value nativeUpdateStarted
				if _, err := nativeUpdateRead(d, "native-started.json", &value); err != nil {
					t.Fatal(err)
				}
				value.Native.Start++
				write("native-started.json", value)
			case "helper-binding":
				var value apkNativeHookAcknowledgment
				if _, err := nativeUpdateRead(d, "native-hook-post-install.json", &value); err != nil {
					t.Fatal(err)
				}
				value.Helper.Executable.SHA256 = strings.Repeat("d", 64)
				write("native-hook-post-install.json", value)
			case "retained-helper":
				if err := os.WriteFile(filepath.Join(d.file.Name(), nativeUpdateHelper), []byte("foreign same-path helper\n"), 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			case "resources":
				write("resources-closed.json", nativeUpdateResourcesClosed{"syswarden-native-update-resources-closed/v1", digest, false, true, true})
			case "result":
				var value nativeUpdateNativeResult
				if _, err := nativeUpdateRead(d, "native-result.json", &value); err != nil {
					t.Fatal(err)
				}
				value.ExitCode = 1
				write("native-result.json", value)
			case "callback":
				var value apkNativeHookAcknowledgment
				if _, err := nativeUpdateRead(d, "native-hook-post-install.json", &value); err != nil {
					t.Fatal(err)
				}
				value.Request.PlanSHA256 = strings.Repeat("c", 64)
				write("native-hook-post-install.json", value)
			case "output":
				if err := os.WriteFile(filepath.Join(d.file.Name(), "native-output.log"), []byte("foreign\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "observed":
				value := execution.Original
				value.ReasonsSHA256 = strings.Repeat("d", 64)
				write("observed.json", value)
			case "transport":
				if err := os.WriteFile(filepath.Join(d.file.Name(), nativeUpdateSocket), []byte("foreign\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-execution":
				execution.PackageName = "syswarden"
			}
			if changed != "" {
				var closed nativeUpdateTerminalClosed
				if _, err := nativeUpdateRead(d, "terminal-closed.json", &closed); err != nil {
					t.Fatal(err)
				}
				raw, err := readAPKTransitionBytes(d, changed, 16<<20)
				if err != nil {
					t.Fatal(err)
				}
				closed.Records[changed] = apkTransitionDigest(raw)
				write("terminal-closed.json", closed)
			}
			if _, err := inspectNativeRepairClosedOrigin(t.Context(), d, digest, execution); err == nil {
				t.Fatal("forged or foreign terminal origin accepted", state)
			}
		})
	}
}

func TestNativeRepairToolRequiresExactOriginalCLI(t *testing.T) {
	for _, state := range []string{"exact", "foreign-tool", "missing-cli", "shared-executable", "old-contract", "no-live-tool"} {
		t.Run(state, func(t *testing.T) {
			artifact := nativeUpdatePairFixture().Candidate
			member, _ := nativeUpdateArchiveMember(artifact.Archive, qualificationPackageCLIPath)
			tool := apkNativeProcess{PID: 42, Start: 99, Executable: nativeActivationRuntimeFile{SHA256: member.SHA256, Identity: apkTransitionIdentity{Links: 1}}}
			switch state {
			case "foreign-tool":
				tool.Executable.SHA256 = strings.Repeat("e", 64)
			case "missing-cli":
				artifact.Archive.Members = artifact.Archive.Members[1:]
			case "shared-executable":
				tool.Executable.Identity.Links = 2
			case "old-contract":
				artifact.Archive.descriptor.descriptor.NativePayloadProtocol = ""
			case "no-live-tool":
				tool.Start = 0
			}
			if err := attestNativeRepairTool(artifact, tool); (err == nil) != (state == "exact") {
				t.Fatal("incorrect original helper identity admission", state, err)
			}
		})
	}
	// Equal versions must remain refused by the existing update validator.
	update := nativeUpdatePairFixture()
	update.Candidate.Version = update.Source.Version
	if err := validateNativeUpdatePair(update); err == nil {
		t.Fatal("repair introduced equal-version update admission")
	}
	if _, err := readNativeRepairClosedRecords(nil, nil, "", nativeUpdateExecution{}); err == nil || errors.Is(err, os.ErrNotExist) { //nolint:staticcheck // SA1012: Deliberate absent context and origin must be refused before any fresh-install provenance is inferred.
		t.Fatal("missing origin became ordinary fresh-install provenance", err)
	}
}

func TestNativeRepairReadableUpdateOrigin(t *testing.T) {
	for _, test := range []struct {
		kind    string
		allowed bool
	}{
		{"legacy-repair", true}, {"published-three-script", true}, {"published-three-script-v1", true}, {"cooperative-three-script", true}, {"cooperative-four-script", true}, {"unproved-three-script", false}, {"relabeled-public", false}, {"wrong-public-digest", false},
	} {
		t.Run(test.kind, func(t *testing.T) {
			p := nativeUpdatePairFixture()
			p.Candidate.Archive.debPostInvoke = test.kind != "legacy-repair"
			p.SourceContract = nativeUpdateProtocol
			switch test.kind {
			case "cooperative-three-script", "unproved-three-script":
				p.Source.Archive.debPostInvoke = test.kind == "cooperative-three-script"
				p.SourceContract = nativeUpdateDEBPostInvokeSource
			case "published-three-script", "published-three-script-v1", "relabeled-public", "wrong-public-digest":
				p.Schema = nativeUpdatePreparationV2
				p.PackageName = "syswarden"
				p.Source.Version = "v4.10.4"
				p.Source.Artifact.SHA256 = "228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf"
				p.SourceContract = "historical-4.10.4-deb-noop-upgrade-v1"
				switch test.kind {
				case "published-three-script-v1":
					p.Schema = nativeUpdatePreparationV1
				case "relabeled-public":
					p.Source.Version = "v5.00.0"
				case "wrong-public-digest":
					p.Source.Artifact.SHA256 = p.Candidate.Archive.Members[0].SHA256
				}
			}
			if err := attestNativeRepairReadableUpdateOrigin(p); (err == nil) != test.allowed {
				t.Fatal("incorrect native repair origin admission", err)
			}
		})
	}
}
