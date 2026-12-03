//go:build linux

package config

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func apkDebtTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}
func apkDebtTestWrite(t *testing.T, root, name string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), raw, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		t.Fatal(err)
	}
}
func apkDebtTestFixture(t *testing.T) (string, string) { return apkDebtTestFixtureWith(t, false) }
func apkDebtTestFixtureWith(t *testing.T, historical bool) (string, string) {
	return apkDebtTestFixturePublication(t, historical, false)
}
func apkDebtTestFixturePublication(t *testing.T, historical, publication bool) (string, string) {
	return apkDebtTestFixtureRecoveryPreCommit(t, historical, publication, false, false)
}
func apkDebtTestFixtureRecoveryPreCommit(t *testing.T, historical, publication, required, recoveryHook bool) (string, string) {
	hook := ""
	if recoveryHook {
		hook = apkDebtTestRecoveryHook
	}
	return apkDebtTestFixtureRecoveryPreCommitWithHook(t, historical, publication, required, hook)
}
func apkDebtTestFixtureRecoveryPreCommitWithHook(t *testing.T, historical, publication, required bool, hook string) (string, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	hash := nativeDebtDigest([]byte("synthetic authenticated input"))
	record := func(name string, value any) string {
		raw := apkDebtTestJSON(t, value)
		apkDebtTestWrite(t, root, name, raw)
		return nativeDebtDigest(raw)
	}
	opaque := func(value any) json.RawMessage {
		return json.RawMessage(strings.TrimSuffix(string(apkDebtTestJSON(t, value)), "\n"))
	}
	directory := nativeDebtFileIdentity{Device: 1, Inode: 2, Mode: syscall.S_IFDIR | 0755, Links: 2}
	file := nativeDebtFileIdentity{Device: 1, Inode: 3, Mode: syscall.S_IFREG | 0750, Links: 1, Size: 20}
	payload := apkDebtOriginalPayload{Schema: "syswarden-apk-original-runtime/v1", Purpose: "retained-original-runtime-evidence-only", PayloadSHA256: hash}
	for _, name := range []string{".", "opt", "opt/syswarden", "opt/syswarden/bin"} {
		payload.Parents = append(payload.Parents, apkDebtOriginalEntry{Path: name, Identity: directory})
	}
	for _, name := range []string{"bin/syswarden-cli", "bin/syswarden-core", "bin/syswarden-tui", "signatures.json"} {
		identity := file
		if name == "signatures.json" {
			identity.Mode = syscall.S_IFREG | 0640
		}
		payload.Files = append(payload.Files, apkDebtOriginalEntry{name, identity, hash})
	}
	database := apkDebtDatabaseLockProposal{Schema: "syswarden-apk-database-lock/v1", Lock: nativeDebtFileIdentity{Device: 1, Inode: 9, Mode: syscall.S_IFREG | 0600, Links: 1}}
	for _, name := range []string{".", "lib", "lib/apk", "lib/apk/db"} {
		database.Parents = append(database.Parents, apkDebtTransitionHostEntry{Path: name, Identity: directory})
	}
	hooks := apkDebtNativeHookProposal{Entries: []apkDebtTransitionHostEntry{{Path: "etc", Identity: directory}}}
	if publication {
		hooks.Entries = append(hooks.Entries, apkDebtTransitionHostEntry{Path: "etc/apk/commit_hooks.d", Identity: directory})
	}
	if hook != "" {
		identity := file
		identity.Mode = syscall.S_IFREG | 0755
		identity.Size = int64(len(hook))
		hooks.Entries = append(hooks.Entries, apkDebtTransitionHostEntry{Path: "etc/apk/commit_hooks.d/syswarden-recovery", Identity: identity, Content: []byte(hook)})
	}
	plan := apkDebtExecutionPlan{RecoveryPreCommitRequired: required, RuntimeActivationPending: true, DatabaseLock: opaque(database), LauncherLineage: opaque(apkDebtLauncherLineageProposal{Absent: true}), NativeHooks: opaque(hooks), NativeHooksSHA256: apkDebtJSONDigest(hooks), OriginalPayload: opaque(payload), OriginalPayloadSHA256: apkDebtJSONDigest(payload), Schema: apkDebtSchema, PreparationSHA256: hash, CandidateAPKChecksum: "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=", CandidateSHA256: hash, CandidateCLISHA256: hash, CandidateCapabilitySHA256: hash, InventorySHA256: hash, EffectPlanSHA256: hash, OriginalLaunchersSHA256: hash, OverlaySHA256: nativeDebtDigest([]byte("usr/local/bin/syswarden\nusr/local/bin/syswarden-tui\n")), Installer: "/sbin/apk", Arguments: []string{"--no-network", "--no-cache", "--repositories-file", "/dev/null", "--overlay-from-stdin", "add", "/" + apkDebtRoot + "/" + hash + "/syswarden-base_5.00.1_x86_64.apk"}}
	if historical {
		plan.SourceExecutableFence = nativeDebtHistoricalFence
	}
	digest := record("execution-plan.json", plan)
	approval := record("execution-approval.json", apkDebtExecutionApproval{apkDebtSchema, "explicit-native-execution", digest, hash})
	helper := nativeDebtRuntimeFile{Identity: file, SHA256: hash}
	helper.Identity.Mode = syscall.S_IFREG | 0700
	if publication {
		apkDebtTestWrite(t, root, "candidate-helper", []byte("synthetic authenticated input"))
		if err := os.Chmod(filepath.Join(root, "candidate-helper"), 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
		info, err := os.Stat(filepath.Join(root, "candidate-helper"))
		if err != nil {
			t.Fatal(err)
		}
		helper.Identity, err = apkDebtIdentity(info)
		if err != nil {
			t.Fatal(err)
		}
	}
	if publication || required {
		apkDebtTestRetainedOriginal(t, root, plan)
	}
	coordinator := nativeDebtFenceProcess{PID: 15, ParentPID: 1, Start: 10, Executable: nativeDebtRuntimeFile{Identity: file, SHA256: hash}}
	child := nativeDebtFenceProcess{PID: 20, ParentPID: 15, Start: 11, Executable: nativeDebtRuntimeFile{Identity: file, SHA256: hash}}
	handoff := apkDebtNativeHandoffRecord{RecoveryPreCommitRequired: required, Schema: apkDebtHandoffSchema, PlanSHA256: digest, ApprovalSHA256: approval, Helper: helper, Coordinator: coordinator}
	if required {
		handoff.Schema = apkDebtRecoveryHandoffSchemaV2
	}
	for _, item := range []struct {
		name  string
		mode  uint32
		entry *apkDebtTransitionHostEntry
	}{{"active-hook", 0700, &handoff.Active}, {"syswarden-transition-v1", 0755, &handoff.Hook}} {
		*item.entry = apkDebtTransitionHostEntry{Path: item.name, Identity: file, Content: apkDebtGateBytes(digest)}
		item.entry.Identity.Mode = syscall.S_IFREG | item.mode
		if publication {
			item.entry.Identity.Size = int64(len(item.entry.Content))
		}
	}
	handoffSHA := record("native-handoff.json", handoff)
	if publication {
		intent := apkDebtGatePublicationIntent{Schema: apkDebtPublicationSchema, PlanSHA256: digest, ApprovalSHA256: approval, Helper: helper, Coordinator: coordinator}
		for _, gate := range []struct {
			entry  apkDebtTransitionHostEntry
			target *apkDebtGatePublication
		}{{handoff.Active, &intent.Dispatcher}, {handoff.Hook, &intent.Hook}} {
			anonymous := gate.entry
			anonymous.Identity.Links = 0
			*gate.target = apkDebtGatePublication{gate.entry.Path, directory, anonymous, apkDebtGateBirth{Seconds: 1}}
		}
		record("native-gate-publication.json", intent)
	}
	fenceSHA := ""
	if historical {
		intent := apkDebtFenceIntent{Schema: "syswarden-apk-source-fence-intent/v1", ExecutionSHA256: digest, HandoffSHA256: handoffSHA, Coordinator: coordinator}
		intent.Fence.Schema = "syswarden-native-executable-fence/v1"
		intent.Fence.Contract = nativeDebtHistoricalFence
		intent.Fence.Path = "opt/syswarden/bin/syswarden-cli"
		intent.Fence.Original = nativeDebtRuntimeFile{Identity: file, SHA256: hash}
		intent.Fence.FencedMode = file.Mode &^ 0111
		intentSHA := record("source-fence-intent.json", intent)
		executable := intent.Fence.Original
		executable.Identity.Mode = intent.Fence.FencedMode
		executable.Identity.ChangedSec++
		fenceSHA = record("source-fenced.json", apkDebtFenced{"syswarden-apk-source-fenced/v1", digest, intentSHA, executable})
	}

	record("native-gate-intent.json", struct {
		Plan string `json:"plan_sha256"`
		Body string `json:"body_sha256"`
	}{digest, nativeDebtDigest(apkDebtGateBytes(digest))})
	record("native-child.json", child)
	output := []byte("Native transaction completed.\n")
	apkDebtTestWrite(t, root, "native-output.txt", output)
	db := []byte("P:syswarden-base\nV:5.00.1-r0\nA:x86_64\n\n")
	apkDebtTestWrite(t, root, "native-post-commit-database.txt", db)
	native := apkDebtNativeResultRecord{Schema: apkDebtSchema, PlanSHA256: digest, ApprovalSHA256: approval, HandoffSHA256: handoffSHA, OutputSHA256: nativeDebtDigest(output), NativeExited: true}
	for i, phase := range []string{"pre-commit", "pre-upgrade", "post-upgrade", "post-commit"} {
		ack := apkDebtNativeHookAcknowledgment{Request: apkDebtNativeHookPacket{apkDebtHandoffSchema, digest, handoffSHA, phase, "request"}, Native: child, Helper: nativeDebtFenceProcess{PID: 21 + i, ParentPID: 20, Start: 12 + uint64(i), Executable: helper}}
		if phase == "post-commit" {
			ack.DatabaseSHA256 = nativeDebtDigest(db)
		}
		native.Acknowledgments[i] = record("native-hook-"+phase+".json", ack)
	}
	if required {
		runtime, err := os.ReadFile(filepath.Join(root, "original-runtime.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		native.RecoveryPreCommit = &apkDebtRecoveryPreCommitObservation{
			Acknowledgment: apkDebtNativeHookAcknowledgment{
				Request: apkDebtNativeHookPacket{apkDebtHandoffSchema, digest, handoffSHA, "recovery-pre-commit", "request"},
				Native:  child,
				Helper:  nativeDebtFenceProcess{PID: 25, ParentPID: child.PID, Start: 16, Executable: nativeDebtRuntimeFile{Identity: file, SHA256: hash}},
			},
			OriginalRuntimeSHA256: nativeDebtDigest(runtime),
		}
	}
	record("native-result.json", native)
	snapshot := []byte("[]\n")
	apkDebtTestWrite(t, root, "observed-host-snapshot.json", snapshot)
	observation := record("post-attestation.json", apkDebtExecutionObservation{apkDebtSchema, "5.00.1", hash, hash, nativeDebtDigest(snapshot)})
	binding := apkDebtLauncherCustodyBinding{digest, approval, hash, hash, hash, hash, hash}
	prepared := apkDebtLauncherReceipt{Schema: "syswarden-apk-launcher-custody/v1", Purpose: "prepared-launcher-custody", Binding: binding}
	preparedSHA := record("launcher-prepared.json", prepared)
	receipt := prepared
	receipt.Purpose = "committed-launcher-custody"
	receipt.PreparedSHA256 = preparedSHA
	receiptSHA := record("launcher-custody.json", receipt)
	for _, state := range []string{"armed", "native-started", "observed", "completed", "resources-closed"} {
		event := apkDebtExecutionEvent{SourceFenceSHA256: fenceSHA, NativeHandoffSHA256: handoffSHA, Schema: apkDebtSchema, State: state, PlanSHA256: digest, ApprovalSHA256: approval}
		if state == "observed" || state == "completed" || state == "resources-closed" {
			event.ObservationSHA256 = observation
		}
		if state == "observed" {
			event.ObservationSHA256 = nativeDebtDigest(snapshot)
		}
		if state == "completed" || state == "resources-closed" {
			event.LauncherReceiptSHA256 = receiptSHA
		}
		record(state+".json", event)
	}
	intent := struct {
		Schema  string `json:"schema"`
		Plan    string `json:"plan_sha256"`
		Handoff string `json:"handoff_sha256"`
		Receipt string `json:"launcher_receipt_sha256"`
	}{apkDebtSchema, digest, handoffSHA, receiptSHA}
	finalized := ""
	for _, name := range []string{"terminal-finalizing.json", "terminal-retirement-intent.json", "terminal-finalized.json"} {
		finalized = record(name, intent)
	}
	for _, item := range []struct {
		name, record string
		original     apkDebtTransitionHostEntry
	}{{"active-hook", "terminal-retire-dispatcher.json", handoff.Active}, {"syswarden-transition-v1", "terminal-retire-gate.json", handoff.Hook}} {
		record(item.record, apkDebtTerminalGateRetirement{apkDebtSchema, item.name, ".syswarden-apk-retired-0123456789abcdef0123456789abcdef", directory, item.original})
	}
	record("terminal-closed.json", apkDebtTerminalClosureRecord{Schema: apkDebtSchema, PlanSHA256: digest, HandoffSHA256: handoffSHA, LauncherReceiptSHA256: receiptSHA, FinalizedSHA256: finalized})
	return root, digest
}
func apkDebtTestVerify(t *testing.T, path, digest string) error {
	t.Helper()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	return verifyAPKDebtExecution(root, digest, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
}

func TestAPKDebtAdmissionReadsCurrentAndHistoricalLauncherReviews(t *testing.T) {
	previous, _ := apkDebtTestFixture(t)
	root, err := os.OpenRoot(previous)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	original, err := root.ReadFile("execution-plan.json")
	if err != nil {
		t.Fatal(err)
	}
	var plan apkDebtExecutionPlan
	if err := nativeDebtJSON(original, &plan); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"v1", "v2", "v2-absent-alias", "mixed-v1", "missing-v2", "duplicate-handle", "missing-alias-handle", "unexpected-alias-handle", "bad-membership", "unknown"} {
		t.Run(variant, func(t *testing.T) {
			path := t.TempDir()
			candidate := plan
			targets := apkDebtLauncherTargetProposal{
				Schema: "syswarden-apk-launcher-targets/v2", Purpose: "upgrade-direct-targets-only",
				OriginalSnapshotSHA256: plan.OriginalLaunchersSHA256, InventorySHA256: plan.InventorySHA256,
				OriginalObjects: &apkDebtLauncherTargetObjects{
					HandleSHA256:      [2]string{nativeDebtDigest([]byte("original cli")), nativeDebtDigest([]byte("original tui"))},
					AliasHandleSHA256: [2]string{nativeDebtDigest([]byte("cli alias")), nativeDebtDigest([]byte("tui alias"))},
					BinNamesSHA256:    nativeDebtDigest([]byte("bounded directory membership")),
				},
			}
			switch variant {
			case "v1":
				targets.Schema, targets.OriginalObjects = "syswarden-apk-launcher-targets/v1", nil
			case "mixed-v1":
				targets.Schema = "syswarden-apk-launcher-targets/v1"
			case "v2-absent-alias":
				targets.Aliases[1].Absent = true
				targets.OriginalObjects.AliasHandleSHA256[1] = ""
			case "missing-alias-handle":
				targets.OriginalObjects.AliasHandleSHA256[0] = ""
			case "unexpected-alias-handle":
				targets.Aliases[1].Absent = true
			case "missing-v2":
				targets.OriginalObjects = nil
			case "duplicate-handle":
				targets.OriginalObjects.HandleSHA256[1] = targets.OriginalObjects.HandleSHA256[0]
			case "bad-membership":
				targets.OriginalObjects.BinNamesSHA256 = ""
			case "unknown":
				targets.Schema = "unknown"
			}
			raw := apkDebtTestJSON(t, targets)
			candidate.LauncherTargets = raw[:len(raw)-1]
			candidate.LauncherTargetsSHA256 = nativeDebtDigest(raw)
			body := apkDebtTestJSON(t, candidate)
			digest := nativeDebtDigest(body)
			apkDebtTestWrite(t, path, "execution-plan.json", body)
			err := apkDebtTestVerify(t, path, digest)
			if variant != "v1" && variant != "v2" && variant != "v2-absent-alias" {
				if err == nil {
					t.Fatal("admitted malformed launcher review")
				}
				return
			}
			if err != nil {
				t.Fatal("unapproved launcher review blocked admission", err)
			}
			approval := apkDebtExecutionApproval{apkDebtSchema, "explicit-native-execution", digest, plan.EffectPlanSHA256}
			apkDebtTestWrite(t, path, "execution-approval.json", apkDebtTestJSON(t, approval))
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("admitted an approved attempt without independent closure")
			}
		})
	}
}

func TestAPKDebtPositiveRequiresCompleteNativeClosure(t *testing.T) {
	path, digest := apkDebtTestFixture(t)
	if err := apkDebtTestVerify(t, path, digest); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"execution-approval.json", "armed.json", "native-started.json", "native-hook-post-upgrade.json", "native-result.json", "resources-closed.json", "terminal-finalizing.json", "terminal-retire-gate.json", "terminal-closed.json"} {
		t.Run(name, func(t *testing.T) {
			path, digest := apkDebtTestFixture(t)
			if err := os.Remove(filepath.Join(path, name)); err != nil {
				t.Fatal(err)
			}
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("partial native execution authorized startup")
			}
		})
	}
	for _, name := range []string{"unresolved.json", "terminal-closed.pending", "unexpected.json", "pre-exclusion-closed.json"} {
		t.Run(name, func(t *testing.T) {
			path, digest := apkDebtTestFixture(t)
			apkDebtTestWrite(t, path, name, []byte("{}\n"))
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("unknown or unresolved phase authorized startup")
			}
		})
	}
}

// Rebind every dependent hash after changing a record. This tests typed phase
// semantics rather than merely detecting a stale content digest.
func apkDebtTestRehash(t *testing.T, path, name string, change func(map[string]any)) {
	t.Helper()
	file := filepath.Join(path, name)
	old, err := os.ReadFile(file) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(old, &object); err != nil {
		t.Fatal(err)
	}
	change(object)
	// Preserve canonical producer key order by replacing only existing scalar
	// values in the original JSON. Field additions are tested separately.
	raw := old
	for key, next := range object {
		var original map[string]any
		if err := json.Unmarshal(old, &original); err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(original[key])
		b, _ := json.Marshal(next)
		if _, exists := original[key]; !exists {
			if key != "launcher_receipt_sha256" {
				t.Fatal("test mutation cannot order an unknown absent field")
			}
			raw = []byte(strings.Replace(string(raw), "\"observation_sha256\":", "\"launcher_receipt_sha256\":"+string(b)+",\"observation_sha256\":", 1))
			continue
		}
		raw = []byte(strings.Replace(string(raw), "\""+key+"\":"+string(a), "\""+key+"\":"+string(b), 1))
	}
	if string(raw) == string(old) {
		t.Fatal("test semantic mutation did not change its record")
	}
	apkDebtTestWrite(t, path, name, raw)
	queue := [][2]string{{nativeDebtDigest(old), nativeDebtDigest(raw)}}
	for len(queue) > 0 {
		pair := queue[0]
		queue = queue[1:]
		entries, err := os.ReadDir(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			p := filepath.Join(path, entry.Name())
			old, err := os.ReadFile(p) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			next := []byte(strings.ReplaceAll(string(old), pair[0], pair[1]))
			if string(next) != string(old) {
				apkDebtTestWrite(t, path, entry.Name(), next)
				queue = append(queue, [2]string{nativeDebtDigest(old), nativeDebtDigest(next)})
			}
		}
	}
}
func TestAPKDebtRejectsRehashedSemanticPhaseChanges(t *testing.T) {
	cases := []struct {
		name, record, key string
		value             any
	}{{"native-not-exited", "native-result.json", "native_exited", false}, {"observed-post-attestation-confusion", "observed.json", "observation_sha256", strings.Repeat("a", 64)}, {"observed-premature-receipt", "observed.json", "launcher_receipt_sha256", strings.Repeat("b", 64)}, {"wrong-phase", "armed.json", "state", "completed"}, {"accepted-product", "completed.json", "product_accepted", true}, {"child-parent", "native-child.json", "parent_pid", float64(99)}, {"closed-schema", "terminal-closed.json", "schema", "foreign/v1"}, {"closed-plan", "terminal-closed.json", "plan_sha256", strings.Repeat("a", 64)}, {"finalized-schema", "terminal-finalized.json", "schema", "foreign/v1"}, {"retired-name", "terminal-retire-gate.json", "name", "foreign-gate"}, {"observed-candidate", "post-attestation.json", "candidate_cli_sha256", strings.Repeat("b", 64)}, {"approval-purpose", "execution-approval.json", "purpose", "implicit"}, {"prepared-purpose", "launcher-prepared.json", "purpose", "committed-launcher-custody"}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, digest := apkDebtTestFixture(t)
			apkDebtTestRehash(t, path, tc.record, func(object map[string]any) { object[tc.key] = tc.value })
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("rehashed semantic mutation authorized startup")
			}
		})
	}
}
func TestAPKDebtInspectionAbsentAndPendingRootsAreReadOnly(t *testing.T) {
	host := t.TempDir()
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid()) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
	before, _ := os.ReadDir(host)
	if err := verifyAPKUpdateDebtAt(context.Background(), host, uid, gid); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadDir(host)
	if len(before) != len(after) {
		t.Fatal("inspection created missing roots")
	}
	root := filepath.Join(host, apkDebtRoot)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"active-hook", ".syswarden-apk-retired-0123456789abcdef0123456789abcdef", ".pending-1"} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(root, name)
			if err := os.WriteFile(file, []byte("retained"), 0600); err != nil {
				t.Fatal(err)
			}
			before, _ := os.Stat(file)
			if err := verifyAPKUpdateDebtAt(context.Background(), host, uid, gid); err == nil {
				t.Fatal("pending custody authorized startup")
			}
			after, _ := os.Stat(file)
			if !nativeDebtSameStat(before, after) {
				t.Fatal("inspection changed retained debt")
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if verifyAPKUpdateDebtAt(ctx, host, uid, gid) == nil {
		t.Fatal("cancelled inspection succeeded")
	}
}

func apkDebtTestRestoration(t *testing.T, witness bool) (string, string) {
	return apkDebtTestRestorationPublication(t, witness, false)
}
func apkDebtTestRestorationPublication(t *testing.T, witness, publication bool) (string, string) {
	t.Helper()
	root, digest := apkDebtTestFixturePublication(t, true, publication)
	keep := map[string]bool{}
	if publication {
		for _, name := range []string{"original-runtime", "original-runtime.json", "candidate-helper", "native-gate-publication.json"} {
			keep[name] = true
		}
	}
	for _, name := range strings.Fields("execution-plan.json execution-approval.json source-fence-intent.json source-fenced.json armed.json native-handoff.json native-gate-intent.json terminal-retire-dispatcher.json terminal-retire-gate.json") {
		keep[name] = true
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !keep[entry.Name()] {
			if err := os.Remove(filepath.Join(root, entry.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !witness {
		for _, name := range []string{"source-fenced.json", "armed.json"} {
			if err := os.Remove(filepath.Join(root, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, suffix := range []string{"dispatcher", "gate"} {
		if err := os.Rename(filepath.Join(root, "terminal-retire-"+suffix+".json"), filepath.Join(root, "source-retire-"+suffix+".json")); err != nil {
			t.Fatal(err)
		}
	}
	if !publication {
		apkDebtTestWrite(t, root, "original-runtime.json", []byte("{}\n"))
		apkDebtTestWrite(t, root, "candidate-helper", []byte("synthetic authenticated input"))
		if err := os.Chmod(filepath.Join(root, "candidate-helper"), 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, "execution-plan.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	var plan apkDebtExecutionPlan
	if err := nativeDebtJSON(raw, &plan); err != nil {
		t.Fatal(err)
	}
	original, err := apkDebtOriginal(plan)
	if err != nil {
		t.Fatal(err)
	}
	evidence := map[string]string{}
	entries, err = os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "source-retire-") || entry.Name() == "original-runtime" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, entry.Name())) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		evidence[entry.Name()] = nativeDebtDigest(raw)
	}
	review := apkDebtRestorationReview{"syswarden-apk-source-restoration-review/v1", digest, plan.PreparationSHA256, apkDebtRestoreAction, original, evidence, nil}
	if publication {
		review.EvidenceIdentities = apkDebtTestReviewIdentities(t, root, evidence)
	}
	reviewRaw := apkDebtTestJSON(t, review)
	apkDebtTestWrite(t, root, "source-restoration-approval.json", reviewRaw)
	restored := original
	restored.Identity.ChangedSec += 2
	apkDebtTestWrite(t, root, "source-restored.json", apkDebtTestJSON(t, apkDebtRestored{"syswarden-apk-source-restored/v1", digest, nativeDebtDigest(reviewRaw), original, restored}))
	closed := nativeDebtSourceRestoreClosed{Schema: "syswarden-apk-source-restoration-closed/v1", ExecutionSHA256: digest, Action: apkDebtRestoreAction, Records: map[string]string{}}
	for name, sum := range evidence {
		closed.Records[name] = sum
	}
	for _, name := range []string{"source-restoration-approval.json", "source-restored.json", "source-retire-dispatcher.json", "source-retire-gate.json"} {
		raw, err := os.ReadFile(filepath.Join(root, name)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		closed.Records[name] = nativeDebtDigest(raw)
	}
	apkDebtTestWrite(t, root, "source-restoration-closed.json", apkDebtTestJSON(t, closed))
	return root, digest
}
func TestAPKDebtHistoricalNativeClosureAndNoDispatchRestoration(t *testing.T) {
	path, digest := apkDebtTestFixtureWith(t, true)
	if err := apkDebtTestVerify(t, path, digest); err != nil {
		t.Fatal(err)
	}
	for _, witness := range []bool{false, true} {
		name := "intent-before-witness"
		if witness {
			name = "positive-fence-witness"
		}
		t.Run(name, func(t *testing.T) {
			path, digest := apkDebtTestRestoration(t, witness)
			if err := apkDebtTestVerify(t, path, digest); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, name := range []string{"native-started.json", "native-child.json", "terminal-closed.json", "native-result.json", "unresolved.json", "native-gate-publication.json"} {
		t.Run(name, func(t *testing.T) {
			path, digest := apkDebtTestRestoration(t, true)
			apkDebtTestWrite(t, path, name, []byte("{}\n"))
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("attempted or unknown restoration state authorized startup")
			}
		})
	}
	for _, tc := range []struct {
		record, key string
		value       any
	}{{"source-restoration-approval.json", "action", "unreviewed"}, {"source-restoration-closed.json", "schema", "foreign/v1"}, {"source-restored.json", "execution_sha256", strings.Repeat("f", 64)}, {"source-fenced.json", "intent_sha256", strings.Repeat("e", 64)}, {"source-fence-intent.json", "handoff_sha256", strings.Repeat("d", 64)}} {
		t.Run(tc.record, func(t *testing.T) {
			path, digest := apkDebtTestRestoration(t, true)
			apkDebtTestRehash(t, path, tc.record, func(object map[string]any) { object[tc.key] = tc.value })
			if err := apkDebtTestVerify(t, path, digest); err == nil {
				t.Fatal("rehashed restoration semantic change authorized startup")
			}
		})
	}
}

func TestAPKDebtRootNamespaceAdmissionPinsRetirementParents(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("root namespace supplies exact production record ownership")
	}
	host := t.TempDir()
	root := filepath.Join(host, apkDebtRoot)
	gateParent := filepath.Join(host, "etc/apk/commit_hooks.d")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(gateParent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	original, digest := apkDebtTestFixture(t)
	journal := filepath.Join(root, "execution-"+digest)
	if err := os.Rename(original, journal); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ parent, record string }{{root, "terminal-retire-dispatcher.json"}, {gateParent, "terminal-retire-gate.json"}} {
		raw, err := os.ReadFile(filepath.Join(journal, item.record)) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
		if err != nil {
			t.Fatal(err)
		}
		var record apkDebtTerminalGateRetirement
		if err := nativeDebtJSON(raw, &record); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(item.parent)
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		record.Parent = nativeDebtFileIdentity{st.Dev, st.Ino, st.Mode, st.Uid, st.Gid, st.Nlink, st.Size, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec}
		apkDebtTestWrite(t, journal, item.record, apkDebtTestJSON(t, record))
	}
	if err := verifyAPKUpdateDebtAt(context.Background(), host, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(gateParent, gateParent+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(gateParent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := verifyAPKUpdateDebtAt(context.Background(), host, 0, 0); err == nil {
		t.Fatal("replacement empty gate parent authorized startup")
	}
}

func TestAPKDebtGateProofRechecksInitiallyAbsentAndEmptyRoots(t *testing.T) {
	host := t.TempDir()
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid()) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
	initial, err := captureAPKDebtGateProof(host, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(host, apkDebtRoot)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	current, err := captureAPKDebtGateProof(host, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if sameAPKDebtGateProof(initial, current) {
		t.Fatal("new transition root was invisible to final gate proof")
	}
	if err := os.WriteFile(filepath.Join(root, "active-hook"), []byte("pending"), 0700); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if _, err := captureAPKDebtGateProof(host, uid, gid); err == nil {
		t.Fatal("late active gate was admitted")
	}
	if err := os.Remove(filepath.Join(root, "active-hook")); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(host, "etc/apk/commit_hooks.d")
	if err := os.MkdirAll(parent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	initial, err = captureAPKDebtGateProof(host, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(parent, parent+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(parent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	current, err = captureAPKDebtGateProof(host, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	if sameAPKDebtGateProof(initial, current) {
		t.Fatal("replacement empty gate parent was admitted")
	}
}
func TestAPKDebtUnapprovedAdmissionRejectsLateApprovalAndMembership(t *testing.T) {
	for _, name := range []string{"execution-approval.json", "armed.json", "unknown.json"} {
		t.Run(name, func(t *testing.T) {
			path := t.TempDir()
			apkDebtTestWrite(t, path, "execution-plan.json", []byte("{}\n"))
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			r := &apkDebtReader{root: root, uid: uint32(os.Geteuid()), gid: uint32(os.Getegid()), records: map[string][]byte{}, identities: map[string]os.FileInfo{}} // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			if _, err := r.read("execution-plan.json"); err != nil {
				t.Fatal(err)
			}
			names, err := apkDebtNames(root, 64)
			if err != nil {
				t.Fatal(err)
			}
			apkDebtTestWrite(t, path, name, []byte("{}\n"))
			if err := verifyAPKDebtUnapproved(r, names); err == nil {
				t.Fatal("late approval or foreign phase passed unapproved admission")
			}
		})
	}
}

func TestAPKDebtFreshLauncherMarkersBlockWithoutTransitionRoot(t *testing.T) {
	for _, name := range []string{"pending.json", ".syswarden-quarantine-0123456789abcdef0123456789abcdef"} {
		t.Run(name, func(t *testing.T) {
			host := t.TempDir()
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid()) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			parent := filepath.Join(host, "var/backups/syswarden-apk-launchers-v1")
			if err := os.MkdirAll(parent, 0700); err != nil {
				t.Fatal(err)
			}
			before, err := captureAPKDebtGateProof(host, uid, gid)
			if err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(parent, name)
			raw := []byte("retain exact pending evidence\n")
			if err := os.WriteFile(marker, raw, 0600); err != nil {
				t.Fatal(err)
			}
			identity, err := os.Lstat(marker)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyAPKUpdateDebtAt(context.Background(), host, uid, gid); err == nil {
				t.Fatal("fresh launcher pending debt authorized direct startup")
			}
			after, err := os.Lstat(marker)
			actual, readErr := os.ReadFile(marker) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil || readErr != nil || !nativeDebtSameStat(identity, after) || string(actual) != string(raw) {
				t.Fatal("read-only startup inspection changed fresh launcher evidence")
			}
			final, err := captureAPKDebtGateProof(host, uid, gid)
			if err == nil && sameAPKDebtGateProof(before, final) {
				t.Fatal("late fresh launcher pending debt escaped final gate check")
			}
			if _, err := os.Lstat(filepath.Join(host, apkDebtRoot)); !os.IsNotExist(err) {
				t.Fatal("inspection created the absent transition root")
			}
		})
	}
}

func TestAPKOperatorRetentionOnlyExtendsItsExactClosedExecution(t *testing.T) {
	path, digest := apkDebtTestFixture(t)
	raw := []byte("separately checked original removal record\n")
	apkDebtTestWrite(t, path, "launcher-retirement.json", raw)
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	planRaw, err := root.ReadFile("execution-plan.json")
	if err != nil {
		t.Fatal(err)
	}
	var plan apkDebtExecutionPlan
	if err := nativeDebtJSON(planRaw, &plan); err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid()) // #nosec G115 -- Linux effective identities are kernel uint32 values.
	for _, which := range []string{"startup", "typed-nil", "wrong-execution", "wrong-receipt", "wrong-cli", "exact", "extra"} {
		t.Run(which, func(t *testing.T) {
			req := &apkOperatorRetentionJournal{execution: digest, retirement: nativeDebtDigest(raw), cli: plan.CandidateCLISHA256}
			var review apkDebtOperatorReview = req
			switch which {
			case "startup":
				review = nil
			case "typed-nil":
				review = (*apkOperatorRetentionJournal)(nil)
			case "wrong-execution":
				req.execution = strings.Repeat("7", 64)
			case "wrong-receipt":
				req.retirement = strings.Repeat("7", 64)
			case "wrong-cli":
				req.cli = strings.Repeat("7", 64)
			case "extra":
				apkDebtTestWrite(t, path, "new-unknown.json", raw)
			}
			err := verifyAPKDebtExecutionWithRetention(root, digest, uid, gid, nil, review)
			if which == "startup" && !errors.Is(err, errAPKUnknownTerminalEvidence) {
				t.Fatalf("normal startup did not refuse the unreviewed retirement: %v", err)
			}
			if which == "typed-nil" {
				if err == nil || !strings.Contains(err.Error(), "no original execution") {
					t.Fatalf("missing review was not refused: %v", err)
				}
				if err := verifyAPKUpdateDebtForRetention(t.Context(), t.TempDir(), uid, gid, review); err == nil {
					t.Fatal("missing review was accepted without an execution directory")
				}
			}
			if (err == nil) != (which == "exact") {
				t.Fatalf("%s: %v", which, err)
			}
			if which == "exact" && (req.observed == nil || len(req.observed.HostSnapshot) == 0 || len(req.observed.Installed) == 0) {
				t.Fatal("missing original closed observations")
			}
		})
	}
}
