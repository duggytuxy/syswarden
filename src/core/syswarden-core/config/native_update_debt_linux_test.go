//go:build linux

package config

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func nativeDebtFixtureOwner(t *testing.T, value int) uint32 {
	t.Helper()
	owner, err := activationOwnerUID(int64(value))
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

const nativeDebtTestHelperBytes = "authenticated exact repair helper fixture\n"

func nativeDebtFixture(t *testing.T, armed, closed bool) (string, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "native")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("a", 64)
	plan := nativeDebtExecution{Schema: "syswarden-native-update-execution/v1", PreparationSHA256: sum, Mode: "active", PackageName: "syswarden", Format: "deb", SourceContract: "historical-4.10.4-deb-noop-upgrade-v1", Original: json.RawMessage(`{}`), SourceArtifactSHA256: sum, CandidateArtifactSHA256: strings.Repeat("b", 64), CandidateCLISHA256: nativeDebtDigest([]byte(nativeDebtTestHelperBytes)), RuntimeActivationPending: true}
	return nativeDebtExecutionFixture(t, root, plan, armed, closed)
}

func nativeDebtExecutionFixture(t *testing.T, root string, plan nativeDebtExecution, armed, closed bool) (string, string) {
	t.Helper()

	raw, _ := json.Marshal(plan)
	raw = append(raw, '\n')
	digest := nativeDebtDigest(raw)
	directory := filepath.Join(root, "execution-"+digest)
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "execution-plan.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if !armed {
		return root, directory
	}
	records := map[string]string{"execution-plan.json": digest}
	write := func(name string, value any) {
		raw := apkDebtTestJSON(t, value)
		apkDebtTestWrite(t, directory, name, raw)
		records[name] = nativeDebtDigest(raw)
	}
	write("execution-approval.json", nativeRepairDebtApproval{"syswarden-native-update-approval/v1", digest, "explicit-native-payload-execution"})
	helperRaw := []byte(nativeDebtTestHelperBytes)
	helperName := filepath.Join(directory, "candidate-helper")
	if err := os.WriteFile(helperName, helperRaw, 0700); err != nil { // #nosec G306 -- Exact helper mode in a private test directory.
		t.Fatal(err)
	}
	info, err := os.Lstat(helperName)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	helper := nativeDebtRuntimeFile{Identity: nativeDebtFileIdentity{stat.Dev, stat.Ino, stat.Mode, 0, 0, stat.Nlink, stat.Size, stat.Mtim.Sec, stat.Mtim.Nsec, stat.Ctim.Sec, stat.Ctim.Nsec}, SHA256: nativeDebtDigest(helperRaw)}
	coordinator := nativeDebtFenceProcess{PID: 23, ParentPID: 12, Start: 42, Executable: helper}
	gate := nativeDebtUpdateGate(digest)
	armedRecord := nativeRepairDebtArmed{"syswarden-native-update-handoff/v1", digest, records["execution-approval.json"], coordinator, helper, apkDebtTransitionHostEntry{Path: "active-hook", Content: gate, Identity: nativeDebtFileIdentity{Device: 1, Inode: 5, Mode: syscall.S_IFREG | 0700, Links: 1, Size: int64(len(gate))}}, nativeDebtFileIdentity{Device: 1, Inode: 6, Mode: syscall.S_IFSOCK | 0600, Links: 1}}
	write("armed.json", armedRecord)
	manager := nativeDebtFenceProcess{PID: 42, ParentPID: coordinator.PID, Start: 91, Executable: nativeDebtRuntimeFile{Identity: nativeDebtFileIdentity{Device: 1, Inode: 7, Mode: syscall.S_IFREG | 0755, Links: 1, Size: 64}, SHA256: strings.Repeat("f", 64)}}
	write("native-started.json", nativeRepairDebtStarted{"syswarden-native-update-started/v1", digest, manager})
	output := []byte("native output\n")
	apkDebtTestWrite(t, directory, "native-output.log", output)
	write("native-result.json", nativeDebtUpdateResult{"syswarden-native-update-result/v1", digest, manager, 0, true, nativeDebtDigest(output)})
	phases := []string{"pre-install", "post-install"}
	switch plan.SourceContract {
	case "source-and-candidate-bound-native-preservation-v1":
		if plan.Format == "rpm" {
			phases = []string{"pre-install", "post-install", "pre-remove", "post-remove"}
		} else {
			phases = []string{"pre-remove", "pre-install", "post-remove", "post-install"}
		}
	case "source-and-candidate-bound-native-preservation-deb-post-invoke-v1":
		phases = []string{"pre-remove", "pre-install", "post-install"}
	}
	child := nativeDebtFenceProcess{PID: 50, ParentPID: manager.PID, Start: 100, Executable: helper}
	for _, phase := range phases {
		child.PID++
		child.Start++
		write("native-hook-"+phase+".json", apkDebtNativeHookAcknowledgment{Request: apkDebtNativeHookPacket{armedRecord.Schema, digest, records["armed.json"], phase, "request"}, Native: manager, Helper: child})
	}
	write("observed.json", json.RawMessage(`{"witness":true}`))
	write("resources-closed.json", nativeRepairDebtResources{"syswarden-native-update-resources-closed/v1", digest, true, true, true})
	if plan.SourceExecutableFence != "" {
		nativeDebtWriteCompletedFenceFixture(t, directory, digest, plan, records)
	}
	if closed {
		raw, _ := json.Marshal(nativeDebtClosure{"syswarden-native-update-closed/v1", digest, plan.Mode, true, records})
		if err := os.WriteFile(filepath.Join(directory, "terminal-closed.json"), append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root, directory
}

func TestNativeUpdateDebtAllowsOnlyUnarmedReviewOrCompleteBoundClosure(t *testing.T) {
	for _, state := range []struct {
		name                   string
		armed, closed, allowed bool
	}{{"unarmed-review", false, false, true}, {"unresolved-native", true, false, false}, {"complete-closed", true, true, true}} {
		t.Run(state.name, func(t *testing.T) {
			root, _ := nativeDebtFixture(t, state.armed, state.closed)
			err := verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			if (err == nil) != state.allowed {
				t.Fatal("wrong native debt admission", err)
			}
		})
	}
}
func TestNativeUpdateDebtRejectsPartialUnknownChangedAndMismatchedEvidence(t *testing.T) {
	for _, kind := range []string{"pending", "dispatcher", "foreign", "changed-result", "missing-resource", "wrong-mode", "claimed-marker", "unarmed-extra", "cancelled", "symlink-root"} {
		t.Run(kind, func(t *testing.T) {
			root, directory := nativeDebtFixture(t, kind != "unarmed-extra", true)
			ctx := t.Context()
			switch kind {
			case "pending":
				if err := os.Mkdir(filepath.Join(root, ".pending-native"), 0700); err != nil {
					t.Fatal(err)
				}
			case "dispatcher":
				if err := os.WriteFile(filepath.Join(root, "active-hook"), []byte("retained"), 0700); err != nil { // #nosec G306 -- synthetic owner-only executable marker tests unresolved native custody
					t.Fatal(err)
				}
			case "foreign":
				if err := os.Mkdir(filepath.Join(root, "unknown"), 0700); err != nil {
					t.Fatal(err)
				}
			case "changed-result":
				if err := os.WriteFile(filepath.Join(directory, "native-result.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-resource":
				if err := os.Remove(filepath.Join(directory, "resources-closed.json")); err != nil {
					t.Fatal(err)
				}
			case "wrong-mode":
				raw, err := os.ReadFile(filepath.Join(directory, "terminal-closed.json")) // #nosec G304 -- fixed record inside this test's private temporary custody directory
				if err != nil {
					t.Fatal(err)
				}
				raw = []byte(strings.Replace(string(raw), `"mode":"active"`, `"mode":"inactive"`, 1))
				if err := os.WriteFile(filepath.Join(directory, "terminal-closed.json"), raw, 0600); err != nil { // #nosec G703 -- deliberate mutation of a fixed private fixture record; no operator input
					t.Fatal(err)
				}
			case "claimed-marker":
				if err := os.WriteFile(filepath.Join(directory, "terminal-closed.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "unarmed-extra":
				if err := os.WriteFile(filepath.Join(directory, "native-started.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "symlink-root":
				alias := root + "-alias"
				if err := os.Symlink(root, alias); err != nil {
					t.Fatal(err)
				}
				root = alias
			}
			if err := verifyNativeUpdateDebtAt(ctx, root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())); err == nil {
				t.Fatal("uncertain native custody admitted new runtime")
			}
		})
	}
}
func TestNativeUpdateDebtMissingRootDoesNotCreateState(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	if err := verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid())); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatal("read-only debt inspection created state")
	}
}

func TestNativeUpdateDebtBindsExplicitRecoveryApproval(t *testing.T) {
	for _, kind := range []string{"complete", "extended-observation", "changed-extended-observation", "wrong-mode", "missing-witness", "changed-observation", "unbound-approval"} {
		t.Run(kind, func(t *testing.T) {
			root, directory := nativeDebtFixture(t, true, true)
			raw, err := os.ReadFile(filepath.Join(directory, "terminal-closed.json")) // #nosec G304 -- fixed record inside this test's private temporary custody directory
			if err != nil {
				t.Fatal(err)
			}
			var closed nativeDebtClosure
			if err := json.Unmarshal(raw, &closed); err != nil {
				t.Fatal(err)
			}
			observation, err := os.ReadFile(filepath.Join(directory, "observed.json")) // #nosec G304 -- fixed synthetic observation inside this test's private temporary directory
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(kind, "extended-observation") {
				observation = []byte(`{"host_sha256":"` + strings.Repeat("a", 64) + `","build_id_unrelated_sha256":"` + strings.Repeat("b", 64) + `"}` + "\n")
				if err := os.WriteFile(filepath.Join(directory, "observed.json"), observation, 0600); err != nil { // #nosec G703 -- exact synthetic extension inside this test's private evidence directory
					t.Fatal(err)
				}
				closed.Records["observed.json"] = nativeDebtDigest(observation)
			}
			evidence := map[string]string{}
			for name, digest := range closed.Records {
				if name != "execution-plan.json" && name != "observed.json" && name != "resources-closed.json" {
					evidence[name] = digest
				}
			}
			recovery := nativeDebtRecovery{"syswarden-native-update-recovery/v1", closed.ExecutionSHA256, "active", "finalize-witnessed-native-payload-result-with-runtime-activation-pending", json.RawMessage(strings.TrimSuffix(string(observation), "\n")), evidence, true}
			switch kind {
			case "wrong-mode":
				recovery.Mode = "inactive"
			case "missing-witness":
				delete(evidence, "armed.json")
			case "changed-observation":
				recovery.Observation = json.RawMessage(`{}`)
			case "changed-extended-observation":
				recovery.Observation = json.RawMessage(strings.Replace(string(recovery.Observation), strings.Repeat("b", 64), strings.Repeat("c", 64), 1))
			}
			raw, err = json.Marshal(recovery)
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, '\n')
			if err := os.WriteFile(filepath.Join(directory, "recovery-approval.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if kind != "unbound-approval" {
				closed.Records["recovery-approval.json"] = nativeDebtDigest(raw)
			}
			raw, err = json.Marshal(closed)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "terminal-closed.json"), append(raw, '\n'), 0600); err != nil {
				t.Fatal(err)
			}
			err = verifyNativeUpdateDebtAt(t.Context(), root, nativeDebtFixtureOwner(t, os.Geteuid()), nativeDebtFixtureOwner(t, os.Getegid()))
			if (err == nil) != (kind == "complete" || kind == "extended-observation") {
				t.Fatal("incorrect recovered debt admission", err)
			}
		})
	}
}
