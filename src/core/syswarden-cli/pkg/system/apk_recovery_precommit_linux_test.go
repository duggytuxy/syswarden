//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func init() {
	if os.Getenv("SYSWARDEN_TEST_RECOVERY_SCOPE") == "1" && os.Getenv("SYSWARDEN_TEST_RECOVERY_PROCESS") == "client" {
		os.Args = []string{os.Args[0], "-test.run=^TestAPKRecoveryPreCommitProcess$", "-test.timeout=20s"}
	}
}

// This helper is an inert component process, never a native package manager.
// Its children exercise actual kernel credentials and direct-parent identity.
func TestAPKRecoveryPreCommitProcess(t *testing.T) {
	mode := os.Getenv("SYSWARDEN_TEST_RECOVERY_PROCESS")
	if mode == "" {
		return
	}
	host, digest := os.Getenv("SYSWARDEN_TEST_RECOVERY_HOST"), os.Getenv("SYSWARDEN_TEST_RECOVERY_DIGEST")
	if mode == "native" {
		barrier := os.NewFile(3, "start")
		ready := os.NewFile(4, "native-ready")
		if _, err := ready.Write([]byte{'R'}); err != nil {
			t.Fatal(err)
		}
		if err := ready.Close(); err != nil {
			t.Fatal(err)
		}
		var signal [1]byte
		if _, err := barrier.Read(signal[:]); err != nil {
			t.Fatal(err)
		}
		if err := barrier.Close(); err != nil {
			t.Fatal(err)
		}
		for _, phase := range strings.Split(os.Getenv("SYSWARDEN_TEST_RECOVERY_PHASES"), ",") {
			cmd := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^TestAPKRecoveryPreCommitProcess$", "-test.timeout=20s")
			cmd.Env = append(os.Environ(), "SYSWARDEN_TEST_RECOVERY_PROCESS=client", "SYSWARDEN_TEST_RECOVERY_PHASE="+phase)
			if phase == apkRecoveryPreCommitPhase {
				cmd.Args = []string{"/opt/syswarden/bin/syswarden-cli", "prepare-package-removal", "--retain-apk-payload"}
				cmd.Env = append(cmd.Env, "SYSWARDEN_TEST_RECOVERY_SCOPE=1")
				if os.Getenv("SYSWARDEN_TEST_RECOVERY_NONMUTATING") == "1" {
					cmd.Args = []string{"/opt/syswarden/bin/syswarden-cli", "status"}
				}
			}
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("helper %s: %v\n%s", phase, err, output)
			}
		}
		return
	}
	phase := os.Getenv("SYSWARDEN_TEST_RECOVERY_PHASE")
	if os.Getenv("SYSWARDEN_TEST_RECOVERY_RAW") != "1" {
		if phase == apkRecoveryPreCommitPhase {
			path, coordinated, err := observeAPKRecoveryPayloadAt(t.Context(), host)
			if err != nil || !coordinated || path != filepath.Join(host, apkTransitionRoot, "execution-"+digest, "original-runtime") {
				t.Fatal(path, coordinated, err)
			}
		} else if err := runAPKTransitionHookAt(t.Context(), host, digest, phase); err != nil {
			t.Fatal(err)
		}
		return
	}
	directory, err := openExistingPinnedServiceDirectory(filepath.Join(host, apkTransitionRoot, "execution-"+digest))
	if err != nil {
		t.Fatal(err)
	}
	defer directory.close()
	raw, err := readAPKTransitionBytes(directory, "native-handoff.json", 16384)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: fmt.Sprintf("/proc/self/fd/%d/%s", directory.fd, apkNativeSocketName), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := configureAPKHookConnection(conn); err != nil {
		t.Fatal(err)
	}
	request := apkNativeHookPacket{apkNativeHandoffSchema, digest, apkTransitionDigest(raw), phase, "request"}
	if err := writeAPKHookPacket(conn, request); err != nil {
		t.Fatal(err)
	}
	response, _, err := readAPKHookPacket(conn)
	request.Status = "continue"
	if err != nil || response != request {
		t.Fatal("observation refused", err, response)
	}
}

type apkRecoveryTransportFixture struct {
	handoff  *apkTransitionHandoff
	plan     apkExecutionPlan
	original []byte
	owner    *pinnedServiceDirectory
}

func newAPKRecoveryTransportFixture(t *testing.T, wrongSource bool) apkRecoveryTransportFixture {
	t.Helper()
	host := apkHookInventoryFixture(t)
	hookPath := filepath.Join(host, apkTransitionGateDirectory, "syswarden-recovery")
	if err := os.WriteFile(hookPath, []byte(apkRecoveryHookSource), 0755); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := os.Chmod(hookPath, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(host, "var/backups"), 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := openAPKTransitionRoot(filepath.Join(host, apkTransitionRoot), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parent.close)
	current, err := observeAPKNativeProcess(t.Context(), os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(host, "opt/syswarden/bin/syswarden-cli")
	if err := os.MkdirAll(filepath.Dir(sourcePath), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	sourceInput, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	sourceOutput, err := os.OpenFile(sourcePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0750) // #nosec G302 G304 -- Exclusive creation of the copied current test executable in the private fixture. Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(sourceOutput, sourceInput)
	if err := errors.Join(copyErr, sourceInput.Close(), sourceOutput.Chmod(0750), sourceOutput.Sync(), sourceOutput.Close()); err != nil { // #nosec G302 -- [0750] Establish the exact 0750 CLI identity required by precommit recovery.
		t.Fatal(err)
	}
	sourceInfo, err := os.Lstat(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	sourceRuntime := nativeActivationRuntimeFile{Identity: apkTransitionStat(sourceInfo.Sys().(*syscall.Stat_t)), SHA256: current.Executable.SHA256}
	hooks, err := captureAPKNativeHooks(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	hookRaw, _ := apkExecutionJSON(hooks)
	sourceIdentity := sourceRuntime.Identity
	if wrongSource {
		sourceIdentity.Inode++
	}
	original := &apkOriginalPayloadProposal{Schema: apkOriginalPayloadSchema, Purpose: "retained-original-runtime-evidence-only", Files: []apkOriginalPayloadEntry{{Path: "bin/syswarden-cli", Identity: sourceIdentity, SHA256: current.Executable.SHA256}}, PayloadSHA256: strings.Repeat("a", 64)}
	originalRaw, _ := apkExecutionJSON(original)
	plan := apkExecutionPlan{RecoveryPreCommitRequired: true, Schema: apkExecutionSchema, EffectPlanSHA256: strings.Repeat("b", 64), CandidateCLISHA256: current.Executable.SHA256, NativeHooks: hooks, NativeHooksSHA256: apkTransitionDigest(hookRaw), OriginalPayload: original, OriginalPayloadSHA256: apkTransitionDigest(originalRaw)}
	raw, _ := apkExecutionJSON(plan)
	digest := apkTransitionDigest(raw)
	path := filepath.Join(host, apkTransitionRoot, "execution-"+digest)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(directory.close)
	write := func(name string, value any) []byte {
		t.Helper()
		body, err := apkExecutionJSON(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeAPKTransitionBytes(directory, name, body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	write("execution-plan.json", plan)
	approval := write("execution-approval.json", apkExecutionApproval{apkExecutionSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256})
	receipt := write("original-runtime.json", apkOriginalPayloadRecord{Schema: apkOriginalPayloadSchema, ProposalSHA256: plan.OriginalPayloadSHA256, PayloadSHA256: original.PayloadSHA256})
	body, _ := apkTransitionGateBytes(digest)
	if err := os.WriteFile(filepath.Join(host, apkTransitionRoot, "active-hook"), body, 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, apkTransitionGateDirectory, apkTransitionGateName), body, 0755); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(host, apkTransitionGateDirectory, apkTransitionGateName), 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	hookDirectory, err := openExistingPinnedServiceDirectory(filepath.Join(host, apkTransitionGateDirectory))
	if err != nil {
		t.Fatal(err)
	}
	h := &apkTransitionHandoff{host: host, directory: directory, parent: parent, hookDirectory: hookDirectory}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	h.record = apkNativeHandoffRecord{RecoveryPreCommitRequired: true, Schema: apkNativeHandoffSchemaV2, PlanSHA256: digest, ApprovalSHA256: apkTransitionDigest(approval), Helper: sourceRuntime, Coordinator: current}
	h.record.Active, err = readAPKNativeHookMode(parent.root, "active-hook", 0700)
	if err != nil {
		t.Fatal(err)
	}
	h.record.Hook, err = readAPKNativeHook(hookDirectory.root, apkTransitionGateName)
	if err != nil {
		t.Fatal(err)
	}
	h.hooks, err = captureAPKNativeHooksWithGate(t.Context(), host, &h.record.Hook)
	if err != nil {
		t.Fatal(err)
	}
	raw = write("native-handoff.json", h.record)
	h.digest = apkTransitionDigest(raw)
	write("native-started.json", apkExecutionEvent{Schema: apkExecutionSchema, State: "native-started", PlanSHA256: digest, ApprovalSHA256: h.record.ApprovalSHA256, NativeHandoffSHA256: h.digest})
	h.listener, err = net.ListenUnix("unixpacket", &net.UnixAddr{Name: fmt.Sprintf("/proc/self/fd/%d/%s", directory.fd, apkNativeSocketName), Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	h.listener.SetUnlinkOnClose(false)
	owner, err := openExistingPinnedServiceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.close)
	h.revalidate = func(context.Context) error {
		if err := attestRetainedDirectoryParent(owner.file.Name(), owner, false); err != nil {
			return err
		}
		info, err := os.Lstat(sourcePath)
		if err != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != sourceRuntime.Identity {
			return errors.New("held original source identity changed")
		}
		return nil
	}
	return apkRecoveryTransportFixture{h, plan, receipt, owner}
}

func TestAPKRecoveryPreCommitCredentialOrderingAndRefusal(t *testing.T) {
	for _, kind := range []string{"before-gate", "after-gate", "missing", "duplicate", "late", "wrong-source", "wrong-native", "changed-hook", "changed-archive", "closed-owner", "cancelled", "scoped", "scoped-peer", "scoped-argv", "scoped-generation", "scoped-parent", "scoped-source", "scoped-native-swap", "scoped-cancel", "scoped-revoked", "scoped-closed-handle", "scoped-swapped-handles", "scoped-nonmutating"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newAPKRecoveryTransportFixture(t, kind == "wrong-source")
			h := fixture.handoff
			phases := []string{apkRecoveryPreCommitPhase, "pre-commit", "pre-upgrade"}
			if kind == "after-gate" {
				phases = []string{"pre-commit", apkRecoveryPreCommitPhase, "pre-upgrade"}
			}
			if kind == "missing" {
				phases = []string{"pre-commit", "pre-upgrade"}
			}
			if kind == "duplicate" {
				phases = []string{apkRecoveryPreCommitPhase, apkRecoveryPreCommitPhase}
			}
			if kind == "late" {
				h.phases = 2
				phases = []string{apkRecoveryPreCommitPhase}
			}
			if kind == "changed-hook" {
				h.revalidate = func(context.Context) error {
					return os.WriteFile(filepath.Join(h.host, apkTransitionGateDirectory, "syswarden-recovery"), []byte("changed\n"), 0755) // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				}
			}
			if kind == "changed-archive" {
				h.revalidate = func(context.Context) error {
					return os.WriteFile(filepath.Join(h.directory.file.Name(), "original-runtime.json"), []byte("{}\n"), 0600)
				}
			}
			if kind == "closed-owner" {
				fixture.owner.close()
			}
			var retainedContext context.Context
			scoped := strings.HasPrefix(kind, "scoped")
			if scoped {
				originalGuard := h.revalidate
				h.revalidate = func(check context.Context) error {
					if err := originalGuard(check); err != nil {
						return err
					}
					proof := apkRecoveryObserverFromContext(check)
					if proof == nil {
						return nil
					} // Other native phases never inherit the exception.
					retainedContext = check
					switch kind {
					case "scoped-closed-handle":
						if err := proof.handles[1].Close(); err != nil {
							return err
						}
					case "scoped-swapped-handles":
						proof.handles[0], proof.handles[1] = proof.handles[1], proof.handles[0]
					case "scoped-generation":
						proof.helper.Start++
					case "scoped-parent":
						proof.helper.ParentPID++
					case "scoped-source":
						proof.helper.Executable.SHA256 = strings.Repeat("f", 64)
					case "scoped-native-swap":
						proof.helper, proof.native = proof.native, proof.helper
					case "scoped-revoked":
						if err := proof.close(); err != nil {
							return err
						}
					case "scoped-cancel":
						cancelled, cancel := context.WithCancel(check)
						cancel()
						check = cancelled
					}
					proc := t.TempDir()
					argv := []string{"/opt/syswarden/bin/syswarden-cli", "prepare-package-removal", "--retain-apk-payload"}
					if kind == "scoped-argv" {
						argv = argv[:2]
					}
					cli := filepath.Join(h.host, "opt/syswarden/bin/syswarden-cli")
					writeFirewallRemovalProcessFixture(t, proc, strconv.Itoa(proof.helper.PID), cli, argv, true)
					if kind == "scoped-peer" {
						writeFirewallRemovalProcessFixture(t, proc, "101", cli, []string{cli, "prepare-package-removal", "--retain-apk-payload"}, true)
					}
					scanner := newFirewallRemovalProcessScannerForTest(t, proc, cli, os.Getpid(), "")
					scanner.readOnlyAPKRecovery, scanner.recoveryContext = proof, check
					return scanInactiveAPKRecoveryProcesses(check, scanner)
				}
			}
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			readyRead, readyWrite, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = readyRead.Close(); _ = readyWrite.Close() })
			executable := filepath.Join(h.host, "opt/syswarden/bin/syswarden-cli")
			command := exec.Command(executable, "-test.run=^TestAPKRecoveryPreCommitProcess$", "-test.timeout=20s") // #nosec G204 -- Execute the private copy of the current test binary with a fixed recovery entry and timeout, without a shell.
			// All descendants stay inside the outer validation supervisor group.
			command.ExtraFiles = []*os.File{read, readyWrite}
			command.Env = append(os.Environ(), "SYSWARDEN_TEST_RECOVERY_PROCESS=native", "SYSWARDEN_TEST_RECOVERY_HOST="+h.host, "SYSWARDEN_TEST_RECOVERY_DIGEST="+h.record.PlanSHA256, "SYSWARDEN_TEST_RECOVERY_PHASES="+strings.Join(phases, ","))
			if kind != "before-gate" && kind != "after-gate" {
				command.Env = append(command.Env, "SYSWARDEN_TEST_RECOVERY_RAW=1")
			}
			if scoped {
				command.Env = append(command.Env, "SYSWARDEN_TEST_RECOVERY_SCOPE=1")
				if kind == "scoped-nonmutating" {
					command.Env = append(command.Env, "SYSWARDEN_TEST_RECOVERY_NONMUTATING=1")
				}
			}
			var output bytes.Buffer
			command.Stdout = &output
			command.Stderr = &output
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				if !waited {
					// Kill only this unreaped direct child; the outer supervisor owns descendants.
					_ = command.Process.Kill()
					_ = command.Wait()
				}
				_ = read.Close()
				_ = write.Close()
			}()
			// The process reports that the copied ELF has reached its native
			// test entry. Hold it there until its kernel identity is recorded.
			if err := readyWrite.Close(); err != nil {
				t.Fatal(err)
			}
			if err := readyRead.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var ready [1]byte
			if _, err := io.ReadFull(readyRead, ready[:]); err != nil || ready[0] != 'R' {
				t.Fatal("copied native test process did not report readiness", err)
			}
			child, err := observeAPKNativeProcess(t.Context(), command.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			if child.Executable != h.record.Helper || child.ParentPID != h.record.Coordinator.PID {
				t.Fatal("ready native fixture differs from its published executable or original parent", child, h.record.Helper)
			}
			raw, _ := apkExecutionJSON(child)
			if err := writeAPKTransitionBytes(h.directory, "native-child.json", raw); err != nil {
				t.Fatal(err)
			}
			if kind == "wrong-native" {
				child.Start++
			}
			if _, err := write.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			_ = write.Close()
			_ = read.Close()
			var refused error
			for range phases {
				if err := h.listener.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					t.Fatal(err)
				}
				conn, err := h.listener.AcceptUnix()
				if err != nil {
					_ = command.Process.Kill()
					childErr := command.Wait()
					waited = true
					t.Fatalf("recovery ingress after %d native phases: %v; child: %v\n%s", h.phases, err, childErr, output.String())
				}
				if err := configureAPKHookConnection(conn); err != nil {
					t.Fatal(err)
				}
				ctx := t.Context()
				if kind == "cancelled" {
					cancelled, cancel := context.WithCancel(ctx)
					cancel()
					ctx = cancelled
				}
				// Call the actual ingress, including kernel packet credentials. The test
				// does not call serve because its refusal also kills the native child.
				phase := []string{"pre-commit", "pre-upgrade", "post-upgrade", "post-commit"}[h.phases]
				refused = h.authorize(ctx, conn, child, phase)
				if retainedContext != nil && apkRecoveryObserverFromContext(retainedContext).check(retainedContext) == nil {
					t.Fatal("retained context kept authority after authenticated callback returned")
				}
				_ = conn.Close()
				if refused != nil {
					break
				}
			}
			if refused != nil {
				_ = command.Process.Kill()
			}
			err = command.Wait()
			waited = true
			positive := kind == "before-gate" || kind == "after-gate" || kind == "scoped"
			if positive {
				if err != nil || refused != nil || h.phases != 2 || h.recoveryPreCommit == nil {
					t.Fatalf("legal credential ordering failed: phases=%d refusal=%v child=%v\n%s", h.phases, refused, err, output.String())
				}
				if err := verifyAPKRecoveryPreCommitObservation(fixture.plan, h.record, h.recoveryPreCommit, child, h.digest, func() ([]byte, error) { return fixture.original, nil }); err != nil {
					t.Fatal(err)
				}
				if err := retainAPKNativeResult(h.directory, h, nil); err == nil {
					t.Fatal("observation replaced missing authoritative acknowledgments")
				}
			} else if refused == nil || err == nil {
				t.Fatal("invalid recovery observation accepted", kind, refused, err, output.String())
			}
		})
	}
}

func TestAPKRecoveryPostCommitUsesDistinctRealLauncherCustody(t *testing.T) {
	fixture := newAPKLauncherFixture(t, "retained")
	lifecycle, err := openAPKLauncherLifecycleStore(t.Context(), fixture.host, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.close(); err != nil {
		t.Fatal(err)
	}
	holder := fixture.prepare(t)
	if err := completeFreshAPKLaunchersAt(t.Context(), fixture.host, nil); err != nil {
		t.Fatal("execution custody blocked independent absent-pending completion", err)
	}
	if err := holder.Revalidate(); err != nil {
		t.Fatal(err)
	}
	foreign, err := openAPKLauncherLifecycleStore(t.Context(), fixture.host, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := completeFreshAPKLaunchersAt(t.Context(), fixture.host, nil); err == nil {
		t.Fatal("foreign lifecycle holder was bypassed")
	}
	if err := foreign.close(); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(fixture.host, apkLauncherLifecycleRoot, "pending.json")
	if err := os.WriteFile(pending, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := completeFreshAPKLaunchersAt(t.Context(), fixture.host, nil); err == nil {
		t.Fatal("invalid pending intent was bypassed")
	}
}

func TestAPKRecoveryDispatcherAbsenceAndInvalidPresence(t *testing.T) {
	host := t.TempDir()
	if path, active, err := observeAPKRecoveryPayloadAt(t.Context(), host); err != nil || active || path != "" {
		t.Fatal(path, active, err)
	}
	if err := os.MkdirAll(filepath.Join(host, "var/backups"), 0700); err != nil {
		t.Fatal(err)
	}
	root, err := openAPKTransitionRoot(filepath.Join(host, apkTransitionRoot), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.close()
	for _, body := range []string{"#!/bin/sh\nexit 0\n", strings.Repeat("a", 64), " --execution-plan " + strings.Repeat("f", 64)} {
		if err := os.WriteFile(filepath.Join(host, apkTransitionRoot, "active-hook"), []byte(body), 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
		if _, active, err := observeAPKRecoveryPayloadAt(t.Context(), host); err == nil || active {
			t.Fatal("foreign dispatcher granted fallback or authority")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := observeAPKRecoveryPayloadAt(ctx, host); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestAPKRecoveryRequiredTerminalProofAndLegacyAbsence(t *testing.T) {
	for _, kind := range []string{"valid", "missing", "source-inode", "source-bytes", "native", "parent", "phase", "plan", "handoff", "archive", "unexpected", "obligation-mismatch"} {
		t.Run(kind, func(t *testing.T) {
			setup := func(_ *authenticatedAPKCandidate, services *apkTransitionServices) {
				if kind == "unexpected" {
					return
				}
				path := filepath.Join(services.hostRoot, apkTransitionGateDirectory, "syswarden-recovery")
				if err := os.WriteFile(path, []byte(apkRecoveryHookSource), 0755); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0755); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
			fixture, factory := apkTerminalCompleteFixtureWithSetup(t, setup)
			path := filepath.Join(fixture.review.Directory, "native-result.json")
			raw, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			var result apkNativeResultRecord
			if err := decodeAPKTransitionJSON(raw, &result); err != nil {
				t.Fatal(err)
			}
			if kind == "unexpected" {
				result.RecoveryPreCommit = &apkRecoveryPreCommitObservation{}
			} else {
				if result.RecoveryPreCommit == nil {
					t.Fatal("modern producer omitted required observation")
				}
				ack := &result.RecoveryPreCommit.Acknowledgment
				switch kind {
				case "missing":
					result.RecoveryPreCommit = nil
				case "source-inode":
					ack.Helper.Executable.Identity.Inode++
				case "source-bytes":
					ack.Helper.Executable.SHA256 = strings.Repeat("f", 64)
				case "native":
					ack.Native.Start++
				case "parent":
					ack.Helper.ParentPID++
				case "phase":
					ack.Request.Phase = "pre-commit"
				case "plan":
					ack.Request.PlanSHA256 = strings.Repeat("f", 64)
				case "handoff":
					ack.Request.HandoffSHA256 = strings.Repeat("f", 64)
				case "archive":
					result.RecoveryPreCommit.OriginalRuntimeSHA256 = strings.Repeat("f", 64)
				case "obligation-mismatch":
					var plan apkExecutionPlan
					planRaw, err := os.ReadFile(filepath.Join(fixture.review.Directory, "execution-plan.json"))
					if err != nil {
						t.Fatal(err)
					}
					if err := decodeAPKTransitionJSON(planRaw, &plan); err != nil {
						t.Fatal(err)
					}
					if err := verifyAPKRecoveryPreCommitObservation(plan, apkNativeHandoffRecord{}, nil, apkNativeProcess{}, "", nil); err == nil {
						t.Fatal("plan obligation was downgraded")
					}
					return
				}
			}
			raw, err = apkExecutionJSON(result)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			authority, err := inspectAPKTerminalFixture(t.Context(), fixture, factory)
			if authority != nil {
				defer authority.Close()
			}
			if (err == nil) != (kind == "valid") {
				t.Fatal("wrong terminal observation outcome", kind, err)
			}
		})
	}
	// A current handoff with no source recovery hook needs no extra observation.
	fixture, factory := apkTerminalCompleteFixture(t)
	authority, err := inspectAPKTerminalFixture(t.Context(), fixture, factory)
	if err != nil {
		t.Fatal("legacy absent observation changed meaning", err)
	}
	if err := authority.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAPKRecoveryClosedCoordinatorNeverAuthorizes(t *testing.T) {
	fixture := newAPKRecoveryTransportFixture(t, false)
	h := fixture.handoff
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.authorizeRecoveryPreCommit(t.Context(), nil, apkNativeProcess{}, apkNativeHookPacket{}, nil); err == nil {
		t.Fatal("closed coordinator authorized a new observation")
	}
}

func TestAPKRecoveryHandoffVersionPreventsDroppedObligation(t *testing.T) {
	fixture := newAPKRecoveryTransportFixture(t, false)
	plan, handoff := fixture.plan, fixture.handoff.record
	plan.RecoveryPreCommitRequired = false
	handoff.RecoveryPreCommitRequired = false
	if err := verifyAPKRecoveryPreCommitObservation(plan, handoff, nil, apkNativeProcess{}, "", nil); err == nil || !strings.Contains(err.Error(), "omitted its source recovery obligation") {
		t.Fatal("v2 became legacy by dropping both flags and proof", err)
	}
	handoff.Schema = apkNativeHandoffSchema
	if err := verifyAPKRecoveryPreCommitObservation(plan, handoff, nil, apkNativeProcess{}, "", nil); err != nil {
		t.Fatal("actual legacy absent fields changed meaning", err)
	}
	if err := verifyAPKRecoveryPreCommitObservation(plan, handoff, &apkRecoveryPreCommitObservation{}, apkNativeProcess{}, "", nil); err == nil {
		t.Fatal("legacy handoff adopted prospective proof")
	}
	plan.RecoveryPreCommitRequired = true
	handoff.RecoveryPreCommitRequired = true
	if err := verifyAPKRecoveryPreCommitObligation(plan, handoff); err == nil {
		t.Fatal("legacy handoff adopted new obligation")
	}
}

func TestAPKRecoveryProofRequiredByRemovalAndRepeatedLineage(t *testing.T) {
	for _, kind := range []string{"valid", "missing-observation", "wrong-archive", "missing-archive", "changed-retained-cli"} {
		t.Run(kind, func(t *testing.T) {
			fixture, proposal := apkRepeatedTransferFixture(t)
			path := filepath.Join(fixture.review.Directory, "native-result.json")
			raw, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			var result apkNativeResultRecord
			if err := decodeAPKTransitionJSON(raw, &result); err != nil || result.RecoveryPreCommit == nil {
				t.Fatal("fixture lacks modern observation", err)
			}
			switch kind {
			case "missing-observation":
				result.RecoveryPreCommit = nil
			case "wrong-archive":
				result.RecoveryPreCommit.OriginalRuntimeSHA256 = strings.Repeat("f", 64)
			case "missing-archive":
				if err := os.Remove(filepath.Join(fixture.review.Directory, "original-runtime.json")); err != nil {
					t.Fatal(err)
				}
			case "changed-retained-cli":
				if err := os.WriteFile(filepath.Join(fixture.review.Directory, "original-runtime/bin/syswarden-cli"), []byte("changed evidence\n"), 0750); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
					t.Fatal(err)
				}
			}
			if kind == "missing-observation" || kind == "wrong-archive" {
				raw, err = apkExecutionJSON(result)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				identity, err := apkLauncherIdentity(info)
				if err != nil {
					t.Fatal(err)
				}
				// Rebind the proposal's bytes/identity so the negative reaches the typed
				// proof consumer, rather than failing only the old record digest.
				for i := range proposal.Previous.Execution {
					if proposal.Previous.Execution[i].Name == "native-result.json" {
						proposal.Previous.Execution[i].Identity = identity
						proposal.Previous.Execution[i].SHA256 = apkTransitionDigest(raw)
					}
				}
			}
			err = preflightAPKLauncherRemovalAt(t.Context(), fixture.services.hostRoot)
			if (err == nil) != (kind == "valid") {
				t.Fatal("wrong removal proof outcome", kind, err)
			}
			source, err := openAPKLauncherTransferSource(t.Context(), fixture.services.hostRoot, proposal, strings.Repeat("c", 64), "")
			if source != nil {
				err = errors.Join(err, source.close())
			}
			if (err == nil) != (kind == "valid") {
				t.Fatal("wrong repeated lineage proof outcome", kind, err)
			}
		})
	}
}

func TestAPKRecoveryRemovalFinalNamedSweepRefusesLateDrift(t *testing.T) {
	for _, kind := range []string{"retained-cli", "journal-record", "retained-extra", "journal-extra", "stable-journal-extra"} {
		t.Run(kind, func(t *testing.T) {
			fixture, _ := apkRepeatedTransferFixture(t)
			holder, err := inspectAPKLauncherLifecycleRemovalAt(t.Context(), fixture.services.hostRoot)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.close()
			injected := false
			holder.store.fault = func(point string) error {
				if !strings.HasPrefix(point, "after-recovery-finalization-record-") || injected {
					return nil
				}
				injected = true
				path := filepath.Join(fixture.review.Directory, "original-runtime/bin/syswarden-cli")
				mode := os.FileMode(0750)
				switch kind {
				case "journal-record":
					path = filepath.Join(fixture.review.Directory, strings.TrimPrefix(point, "after-recovery-finalization-record-"))
					mode = 0600
				case "retained-extra":
					path = filepath.Join(fixture.review.Directory, "original-runtime/unexpected")
					mode = 0600
				case "journal-extra":
					path = filepath.Join(fixture.review.Directory, "unexpected.json")
					mode = 0600
				}
				return os.WriteFile(path, []byte("late deterministic mutation\n"), mode)
			}
			if kind == "stable-journal-extra" {
				if err := os.WriteFile(filepath.Join(fixture.review.Directory, "unexpected.json"), []byte("stable debris\n"), 0600); err != nil {
					t.Fatal(err)
				}
				err := holder.attestExecutionFinalization()
				if err == nil || injected {
					t.Fatal("stable unknown journal member was accepted", err, injected)
				}
				return
			}
			err = holder.attestExecutionFinalization()
			if !injected || err == nil {
				t.Fatal("late evidence drift escaped final cheap sweep", kind, injected, err)
			}
		})
	}
}
