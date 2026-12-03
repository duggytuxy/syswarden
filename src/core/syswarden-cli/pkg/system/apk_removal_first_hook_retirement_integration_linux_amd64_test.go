//go:build linux && amd64 && syswarden_retirement_integration

package system

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syswarden-cli/pkg/preparationdebt"
	"testing"
)

// Production serializers and the actual disk writer feed the strict
// reader. Synthetic phase observations grant no live owner or helper authority.
func apkRetirementFirstHookIntegratedChain(t *testing.T) (preparationdebt.Intent, []byte, [][]byte) {
	t.Helper()
	intent, _, old := apkRetirementIntegratedChain(t)
	var first apkRemovalPreparationReceipt
	if err := json.Unmarshal(old[0], &first); err != nil {
		t.Fatal(err)
	}
	var scope apkRemovalPreparationScope
	if err := json.Unmarshal(apkRetirementIntegratedJSON(t, first.Request.Scope), &scope); err != nil {
		t.Fatal(err)
	}
	scope.Schema = apkRemovalFirstHookScopeSchema
	scope.Purpose = apkRemovalFirstHookPurpose
	scope.NativeResume = true
	hooks := apkNativeHookProposal{}
	for i, name := range []string{".", "etc", "etc/apk", "etc/apk/commit_hooks.d", "lib", "lib/apk", "lib/apk/commit_hooks.d"} {
		hooks.Entries = append(hooks.Entries, apkTransitionHostEntry{Path: name, Identity: apkTransitionIdentity{Device: 2, Inode: uint64(700 + i), Mode: 0040755, Links: 2, Size: 4096, ModifiedSec: 1, ChangedSec: 1}})
	}
	args, err := apkRemovalStoppedNativeArguments(scope.Selected.PackageName)
	if err != nil {
		t.Fatal(err)
	}
	scope.FirstHook = &apkRemovalFirstHookScope{Producer: apkRemovalFirstHookProducerProfile, GatePath: (apkTransitionGateDirectory + "/" + apkRemovalGateName), SourceDescriptor: 3, NativeArguments: args, Hooks: hooks, AbortOnly: true}
	_, scopeSHA, err := scope.canonical()
	if err != nil {
		t.Fatal(err)
	}
	intent.Schema = preparationdebt.EmptyRepositoriesIntentSchema
	intent.ScopeSHA256 = scopeSHA
	first.Request.Invocation.Approval = scopeSHA
	o := first.Original
	gateBytes, err := apkRemovalFirstHookGateBytes(o.Supervisor.PID)
	if err != nil {
		t.Fatal(err)
	}
	repositories := &apkRemovalRepositoryBinding{
		Descriptor: 8, Identity: apkTransitionIdentity{Device: 2, Inode: 840, Mode: 0100400, ModifiedSec: 1, ChangedSec: 1},
		SHA256: apkTransitionDigest(nil), Seals: 0x2f,
	}
	hook := apkRemovalFirstHookIntent{Schema: apkRemovalFirstHookIntentSchema, Repositories: repositories, Challenge: strings.Repeat("c", 64), ScopeSHA256: scopeSHA, SnapshotSHA256: o.SnapshotSHA256, Keeper: o.Keeper, Supervisor: o.Supervisor, Native: o.Native, GatePath: (apkTransitionGateDirectory + "/" + apkRemovalGateName), GateContent: gateBytes, BindingPath: apkRemovalFirstHookRoot + "/binding.json", SocketPath: apkRemovalFirstHookRoot + "/hook.sock", HooksBeforeSHA256: apkRetirementFirstHookDigest(t, hooks), DeadlineBootNano: first.Request.Invocation.DeadlineBootNano}
	lock := apkDatabaseLockProposal{Schema: "syswarden-apk-database-lock/v1", Lock: apkTransitionIdentity{Device: 2, Inode: 800, Mode: 0100600, Links: 1}}
	for i, name := range []string{".", "lib", "lib/apk", "lib/apk/db"} {
		entry := apkTransitionHostEntry{Path: name, Identity: apkTransitionIdentity{Device: 2, Inode: uint64(810 + i), Mode: 0040755, Links: 2, Size: 4096, ModifiedSec: 1, ChangedSec: 1}}
		for _, e := range hooks.Entries {
			if e.Path == name {
				entry = e
			}
		}
		lock.Parents = append(lock.Parents, entry)
	}
	gate := apkTransitionHostEntry{Path: (apkTransitionGateDirectory + "/" + apkRemovalGateName), Identity: apkTransitionIdentity{Device: 2, Inode: 820, Mode: 0100755, Links: 1, Size: int64(len(hook.GateContent))}, Content: hook.GateContent}
	published := apkNativeHookProposal{Entries: append(append([]apkTransitionHostEntry(nil), hooks.Entries...), gate)}
	sort.Slice(published.Entries, func(i, j int) bool { return published.Entries[i].Path < published.Entries[j].Path })
	for i := range published.Entries {
		if published.Entries[i].Path == "etc/apk/commit_hooks.d" {
			published.Entries[i].Identity.ChangedSec++
			published.Entries[i].Identity.ModifiedSec++
			published.Entries[i].Identity.Size++
		}
	}
	plan := apkRemovalBarrierPlan{Repositories: repositories, Original: o.Binding, SnapshotSHA256: o.SnapshotSHA256, Supervisor: o.Supervisor, Native: o.Native, Helper: o.Keeper.Executable, Lock: lock, Gate: gate, Hooks: published, Warnings: []string{}, RuntimeSHA256: apkRetirementFirstHookDigest(t, scope.Runtime), StartupSHA256: strings.Repeat("d", 64)}
	planDigest, err := apkRemovalBarrierPlanDigest(plan)
	if err != nil {
		t.Fatal(err)
	}
	binding := apkRemovalFirstHookBinding{Schema: apkRemovalFirstHookBindingSchema, Intent: hook, IntentSHA256: apkRetirementFirstHookDigest(t, hook), Plan: plan, PlanSHA256: planDigest}
	if err := validateAPKRemovalFirstHookBinding(binding); err != nil {
		t.Fatal(err)
	}
	fdinfo := []byte(fmt.Sprintf("pos:\t0\nflags:\t02100002\nmnt_id:\t1\nino:\t%d\nlock:\t1: FLOCK ADVISORY WRITE %d 00:10a:%d 0 EOF\n", lock.Lock.Inode, o.Native.PID, lock.Lock.Inode))
	display, err := parseAPKRemovalDescriptorFlock(fdinfo, o.Native.PID, lock.Lock.Inode, 1)
	if err != nil {
		t.Fatal(err)
	}
	held := apkRemovalFirstHookHeld{Schema: apkRemovalFirstHookHeldSchema, Binding: binding, HandoffSHA256: apkRetirementFirstHookDigest(t, binding)}
	held.Observation = apkRemovalBarrierObservation{Repositories: repositories, PlanSHA256: binding.PlanSHA256, HooksSHA256: apkRetirementFirstHookDigest(t, published), Peer: apkRemovalHookPeerObservation{Request: apkNativeHookPacket{Schema: "syswarden-apk-removal-hook-observation/v1", PlanSHA256: binding.PlanSHA256, HandoffSHA256: held.HandoffSHA256, Phase: "pre-commit", Status: "request"}, Supervisor: o.Supervisor, Native: o.Native, Helper: apkNativeProcess{PID: 14, ParentPID: o.Native.PID, Start: 104, Executable: plan.Helper}}, State: apkRemovalPreCommitObservation{Native: o.Native, Supervisor: o.Supervisor, Lock: lock.Lock, DescriptorLock: apkRemovalDescriptorLockObservation{Native: o.Native, Descriptor: "6", Lock: lock.Lock, MountID: 1, KernelDevice: display, InfoSHA256: apkTransitionDigest(fdinfo)}, WorldSHA256: scope.World.SHA256, DatabaseSHA256: scope.Database.SHA256}, Output: apkRemovalOutputObservation{Native: o.Native, Output: apkTransitionIdentity{Device: 2, Inode: 830, Mode: 0100600, Links: 0, Size: 128}, SHA256: strings.Repeat("f", 64)}, Summary: apkRemovalSummaryObservation{PackageName: scope.Selected.PackageName, Version: "5.00.1-r0", OutputSHA256: strings.Repeat("f", 64)}}
	var receipts [][]byte
	for i := 0; i < 16; i++ {
		n := i
		if i >= 9 {
			n = i - 2
		}
		var legacy apkRemovalPreparationReceipt
		if i != 7 && i != 8 {
			if err := json.Unmarshal(old[n], &legacy); err != nil {
				t.Fatal(err)
			}
		} else {
			legacy = first
			legacy.Request = apkRemovalPreparationJournalRequest{Index: -1}
		}
		r := apkRemovalPreparationReceipt{Schema: apkRemovalFirstHookReceiptSchema, OriginalRepositories: repositories, Transaction: intent.Transaction, ScopeSHA256: scopeSHA, Original: o, Request: legacy.Request, TerminalRestoration: i == 15, NativeResume: i >= 8}
		r.Request.Schema = apkRemovalFirstHookRequestSchema
		r.Request.Challenge = fmt.Sprintf("%064x", i+1)
		switch i {
		case 0:
			r.Request.Scope = &scope
			r.Request.Invocation = first.Request.Invocation
		case 7:
			r.Request.Operation = "first-hook-intent"
			r.Request.FirstHookIntent = &hook
		case 8:
			r.Request.Operation = "first-hook-held"
			r.Request.FirstHookHeld = &held
		}
		receipts = append(receipts, apkRetirementIntegratedJSON(t, r))
	}
	head := apkRetirementFirstHookIntegratedRechain(t, &intent, receipts)
	return intent, head, receipts
}

func apkRetirementFirstHookDigest(t *testing.T, v any) string {
	t.Helper()
	return preparationdebt.Digest(apkRetirementIntegratedJSON(t, v))
}
func apkRetirementFirstHookIntegratedRechain(t *testing.T, intent *preparationdebt.Intent, receipts [][]byte) []byte {
	t.Helper()
	previous := ""
	var head []byte
	for i, raw := range receipts {
		var r apkRemovalPreparationReceipt
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		r.Sequence = uint64(i + 1)
		r.PreviousSHA256 = previous
		r.Request.Sequence = r.Sequence
		r.Request.PreviousSHA256 = previous
		receipts[i] = apkRetirementIntegratedJSON(t, r)
		sum := preparationdebt.Digest(receipts[i])
		head = append(head, apkRetirementIntegratedJSON(t, apkRemovalPreparationHead{Schema: apkRemovalFirstHookHeadSchema, Transaction: intent.Transaction, Sequence: r.Sequence, PreviousSHA256: previous, ReceiptSHA256: sum})...)
		previous = sum
	}
	intent.HeadSHA256 = preparationdebt.Digest(head)
	intent.TerminalReceiptSHA256 = previous
	return head
}
func TestAPKFirstHookWriterToStrictHeldReader(t *testing.T) {
	host := t.TempDir()
	parent := filepath.Join(host, "var/backups")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	d := apkRetirementDiskFixtureCountAt(t, parent, 16)
	intent, head, receipts := apkRetirementFirstHookIntegratedChain(t)
	for name, row := range d.sourceFiles {
		raw := head
		if name != "head.log" {
			var index int
			if _, err := fmt.Sscanf(filepath.Base(name), "receipt-%06d.json", &index); err != nil || index < 1 || index > 16 {
				t.Fatal("receipt index differs", err)
			}
			raw = receipts[index-1]
		}
		if err := row.file.Truncate(0); err != nil {
			t.Fatal(err)
		}
		if _, err := row.file.WriteAt(raw, 0); err != nil {
			t.Fatal(err)
		}
		if err := row.file.Sync(); err != nil {
			t.Fatal(err)
		}
		info, err := row.file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		row.identity, row.sha = apkRemovalHostIdentity(info), preparationdebt.Digest(raw)
		d.sourceFiles[name] = row
	}
	d.intent = intent
	apkRetirementIntegratedCommit(t, d)
	observed, err := preparationdebt.InspectHeldCatalogForIntegrationTest(t.Context(), host, d.parent.root, d.catalog.root, d.catalog.file)
	if err != nil || observed.Entries != 1 || observed.LastCommitSHA256 != d.commitSHA {
		t.Fatal("strict first-hook reader after actual writer commit", err)
	}
	if err := d.check(t.Context()); err != nil {
		t.Fatal("reader changed original writer custody", err)
	}
}
