//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// Prospective fixtures describe data only. They cannot create a native process,
// helper barrier, owner, approval, ACK or recovery authority.
func firstHookFixture(t *testing.T) (Intent, []byte, [][]byte) {
	t.Helper()
	intent, _, old := fixtureChain(t)
	var first archivedReceipt
	if err := json.Unmarshal(old[0], &first); err != nil {
		t.Fatal(err)
	}
	var scope firstHookScope
	if err := json.Unmarshal(first.Request.Scope, &scope.archivedScope); err != nil {
		t.Fatal(err)
	}
	scope.Schema = "syswarden-apk-removal-preparation-scope/v2"
	scope.Purpose = firstHookPurpose
	scope.NativeResume = true
	hooks := firstHookHooks{}
	for i, name := range []string{".", "etc", "etc/apk", "etc/apk/commit_hooks.d", "lib", "lib/apk", "lib/apk/commit_hooks.d"} {
		hooks.Entries = append(hooks.Entries, firstHookHostEntry{Path: name, Identity: Identity{Device: 2, Inode: uint64(700 + i), Mode: 0040755, Links: 2, Size: 4096, ModifiedSec: 1, ChangedSec: 1}})
	}
	scope.FirstHook = &firstHookScopeFields{Producer: "original-supervisor-fd3-interpreter-and-abort/v1", GatePath: firstHookGate, SourceDescriptor: 3, NativeArguments: []string{"/sbin/apk", "--no-network", "--no-logfile", "--no-cache", "--uvol-manager=none", "--interactive", "-v", "del", scope.Selected.PackageName}, Hooks: hooks, AbortOnly: true}
	scopeRaw := mustJSON(t, scope)
	scopeSHA := Digest(scopeRaw)
	intent.Schema = FirstHookIntentSchema
	intent.ScopeSHA256 = scopeSHA
	first.Request.Invocation.Approval = scopeSHA
	o := first.Original
	hook := firstHookIntent{Schema: "syswarden-apk-removal-first-hook-intent/v1", Challenge: strings.Repeat("c", 64), ScopeSHA256: scopeSHA, SnapshotSHA256: o.SnapshotSHA256, Keeper: o.Keeper, Supervisor: o.Supervisor, Native: o.Native, GatePath: firstHookGate, GateContent: []byte(fmt.Sprintf("#!/proc/%d/fd/3 internal-apk-removal-first-hook\n# binding: %s/binding.json\n", o.Supervisor.PID, firstHookRoot)), BindingPath: firstHookRoot + "/binding.json", SocketPath: firstHookRoot + "/hook.sock", HooksBeforeSHA256: firstHookDigest(hooks), DeadlineBootNano: first.Request.Invocation.DeadlineBootNano}
	lock := firstHookLock{Schema: "syswarden-apk-database-lock/v1", Lock: Identity{Device: 2, Inode: 800, Mode: 0100600, Links: 1}}
	for i, name := range []string{".", "lib", "lib/apk", "lib/apk/db"} {
		entry := firstHookHostEntry{Path: name, Identity: Identity{Device: 2, Inode: uint64(810 + i), Mode: 0040755, Links: 2, Size: 4096, ModifiedSec: 1, ChangedSec: 1}}
		for _, e := range hooks.Entries {
			if e.Path == name {
				entry = e
			}
		}
		lock.Parents = append(lock.Parents, entry)
	}
	gate := firstHookHostEntry{Path: firstHookGate, Identity: Identity{Device: 2, Inode: 820, Mode: 0100755, Links: 1, Size: int64(len(hook.GateContent))}, Content: hook.GateContent}
	published := firstHookHooks{Entries: append(append([]firstHookHostEntry(nil), hooks.Entries...), gate)}
	sort.Slice(published.Entries, func(i, j int) bool { return published.Entries[i].Path < published.Entries[j].Path })
	for i := range published.Entries {
		if published.Entries[i].Path == "etc/apk/commit_hooks.d" {
			published.Entries[i].Identity.ChangedSec++
			published.Entries[i].Identity.ModifiedSec++
			published.Entries[i].Identity.Size++
		}
	}
	plan := firstHookPlan{Original: o.Binding, SnapshotSHA256: o.SnapshotSHA256, Supervisor: o.Supervisor, Native: o.Native, Helper: o.Keeper.Executable, Lock: lock, Gate: gate, Hooks: published, Warnings: []string{}, RuntimeSHA256: firstHookDigest(scope.Runtime), StartupSHA256: strings.Repeat("d", 64)}
	binding := firstHookBinding{Schema: "syswarden-apk-removal-first-hook-binding/v1", Intent: hook, IntentSHA256: firstHookDigest(hook), Plan: plan, PlanSHA256: firstHookDigest(plan)}
	held := firstHookHeld{Schema: "syswarden-apk-removal-first-hook-held/v1", Binding: binding, HandoffSHA256: firstHookDigest(binding)}
	held.Observation = firstHookObservation{PlanSHA256: binding.PlanSHA256, HooksSHA256: firstHookDigest(published), Peer: firstHookPeer{Request: firstHookPacket{Schema: "syswarden-apk-removal-hook-observation/v1", PlanSHA256: binding.PlanSHA256, HandoffSHA256: held.HandoffSHA256, Phase: "pre-commit", Status: "request"}, Supervisor: o.Supervisor, Native: o.Native, Helper: archivedProcess{PID: 14, ParentPID: o.Native.PID, Start: 104, Executable: plan.Helper}}, State: firstHookState{Native: o.Native, Supervisor: o.Supervisor, Lock: lock.Lock, DescriptorLock: firstHookDescriptor{Native: o.Native, Descriptor: "6", Lock: lock.Lock, MountID: 1, KernelDevice: "00:02:800", InfoSHA256: strings.Repeat("e", 64)}, WorldSHA256: scope.World.SHA256, DatabaseSHA256: scope.Database.SHA256}, Output: firstHookOutput{Native: o.Native, Output: Identity{Device: 2, Inode: 830, Mode: 0100600, Links: 0, Size: 128}, SHA256: strings.Repeat("f", 64)}, Summary: firstHookSummary{PackageName: scope.Selected.PackageName, Version: "5.00.1-r0", OutputSHA256: strings.Repeat("f", 64)}}
	var receipts [][]byte
	for i := 0; i < 16; i++ {
		n := i
		if i >= 9 {
			n = i - 2
		}
		var legacy archivedReceipt
		if i != 7 && i != 8 {
			if err := json.Unmarshal(old[n], &legacy); err != nil {
				t.Fatal(err)
			}
		} else {
			legacy = first
			legacy.Request = archivedRequest{Index: -1}
		}
		r := firstHookReceipt{Schema: "syswarden-apk-removal-preparation-receipt/v2", Transaction: intent.Transaction, ScopeSHA256: scopeSHA, Original: o, Request: firstHookRequest{archivedRequest: legacy.Request}, TerminalRestoration: i == 15, NativeResume: i >= 8}
		r.Request.Schema = "syswarden-apk-removal-preparation-request/v2"
		r.Request.Challenge = fmt.Sprintf("%064x", i+1)
		switch i {
		case 0:
			r.Request.Scope = bytes.TrimSuffix(scopeRaw, []byte{'\n'})
			r.Request.Invocation = first.Request.Invocation
		case 7:
			r.Request.Operation = "first-hook-intent"
			r.Request.FirstHookIntent = &hook
		case 8:
			r.Request.Operation = "first-hook-held"
			r.Request.FirstHookHeld = &held
		}
		receipts = append(receipts, mustJSON(t, r))
	}
	head := firstHookRechain(t, &intent, receipts)
	return intent, head, receipts
}
func firstHookRechain(t *testing.T, intent *Intent, receipts [][]byte) []byte {
	t.Helper()
	previous := ""
	var head []byte
	for i, raw := range receipts {
		var r firstHookReceipt
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		r.Sequence = uint64(i + 1)
		r.PreviousSHA256 = previous
		r.Request.Sequence = r.Sequence
		r.Request.PreviousSHA256 = previous
		receipts[i] = mustJSON(t, r)
		sum := Digest(receipts[i])
		headSchema := "syswarden-apk-removal-preparation-head/v2"
		if intent.Schema == EmptyRepositoriesIntentSchema {
			headSchema = "syswarden-apk-removal-preparation-head/v3"
		}
		head = append(head, mustJSON(t, archivedHead{Schema: headSchema, Transaction: intent.Transaction, Sequence: r.Sequence, PreviousSHA256: previous, ReceiptSHA256: sum})...)
		previous = sum
	}
	intent.HeadSHA256 = Digest(head)
	intent.TerminalReceiptSHA256 = previous
	return head
}
func rebindFirstHookHeld(h *firstHookHeld) {
	h.Binding.IntentSHA256 = firstHookDigest(h.Binding.Intent)
	h.Binding.PlanSHA256 = firstHookDigest(h.Binding.Plan)
	h.HandoffSHA256 = firstHookDigest(h.Binding)
	h.Observation.PlanSHA256 = h.Binding.PlanSHA256
	h.Observation.HooksSHA256 = firstHookDigest(h.Binding.Plan.Hooks)
	h.Observation.Peer.Request.PlanSHA256 = h.Binding.PlanSHA256
	h.Observation.Peer.Request.HandoffSHA256 = h.HandoffSHA256
}
func TestFirstHookArchiveSeparateProspectiveChain(t *testing.T) {
	intent, head, receipts := firstHookFixture(t)
	if err := validateArchiveChain(intent, head, receipts); err != nil {
		t.Fatal(err)
	}
	oldIntent, oldHead, oldReceipts := fixtureChain(t)
	if err := validateArchiveChain(oldIntent, oldHead, oldReceipts); err != nil {
		t.Fatal("Historical data changed", err)
	}
	for _, schema := range []string{IntentSchema, NoEffectIntentSchema, PrefixIntentSchema} {
		changed := intent
		changed.Schema = schema
		if err := validateArchiveChain(changed, head, receipts); err == nil {
			t.Fatal("Prospective chain accepted as historical", schema)
		}
	}
	oldIntent.Schema = FirstHookIntentSchema
	if err := validateArchiveChain(oldIntent, oldHead, oldReceipts); err == nil {
		t.Fatal("Historical chain became first-hook evidence")
	}
}
func TestFirstHookArchiveRejectsRechainedPhaseChanges(t *testing.T) {
	for _, name := range []string{"early-resume", "missing-resume", "erase", "ack", "old-schema", "reordered", "replayed-challenge", "intent-on-image", "held-on-terminal", "missing-held", "extra-image", "early-terminal", "changed-original", "changed-deadline", "wrong-gate-interpreter", "prefix", "truncated", "intent-only-prefix", "held-only-prefix", "extra-receipt"} {
		t.Run(name, func(t *testing.T) {
			intent, _, receipts := firstHookFixture(t)
			index := 8
			if name == "early-resume" {
				index = 7
			}
			if name == "intent-on-image" {
				index = 1
			}
			if name == "held-on-terminal" {
				index = 15
			}
			if name == "changed-deadline" || name == "wrong-gate-interpreter" {
				index = 7
			}
			var r firstHookReceipt
			if err := json.Unmarshal(receipts[index], &r); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "early-resume":
				r.NativeResume = true
			case "missing-resume":
				r.NativeResume = false
			case "erase":
				r.PackageErase = true
			case "ack":
				r.HookAcknowledgment = true
			case "old-schema":
				r.Schema = "syswarden-apk-removal-preparation-receipt/v1"
			case "reordered":
				r.Request.Operation = "restore-intent"
			case "replayed-challenge":
				r.Request.Challenge = fmt.Sprintf("%064x", 1)
			case "intent-on-image":
				r.Request.FirstHookIntent = &firstHookIntent{}
			case "held-on-terminal":
				r.Request.FirstHookHeld = &firstHookHeld{}
			case "missing-held":
				r.Request.FirstHookHeld = nil
			case "extra-image":
				r.Request.Image = &image{}
			case "early-terminal":
				r.TerminalRestoration = true
			case "changed-original":
				r.Original.Native.Start++
			case "changed-deadline":
				r.Request.FirstHookIntent.DeadlineBootNano++
			case "wrong-gate-interpreter":
				r.Request.FirstHookIntent.GateContent = []byte("#!/bin/sh\n")
			case "prefix":
				intent.PrefixCount = 3
			}
			receipts[index] = mustJSON(t, r)
			if name == "truncated" {
				receipts = receipts[:15]
			}
			if name == "intent-only-prefix" {
				receipts = receipts[:8]
			}
			if name == "held-only-prefix" {
				receipts = receipts[:9]
			}
			if name == "extra-receipt" {
				receipts = append(receipts, receipts[15])
			}
			head := firstHookRechain(t, &intent, receipts)
			if err := validateArchiveChain(intent, head, receipts); err == nil {
				t.Fatal("Changed prospective phase accepted", name)
			}
		})
	}
}
func TestFirstHookArchiveRejectsReboundHeldChanges(t *testing.T) {
	changes := map[string]func(*firstHookHeld){
		"original":              func(h *firstHookHeld) { h.Binding.Plan.Original.StartTicks++ },
		"native":                func(h *firstHookHeld) { h.Binding.Plan.Native.Start++ },
		"helper-image":          func(h *firstHookHeld) { h.Binding.Plan.Helper.Identity.Inode++ },
		"runtime":               func(h *firstHookHeld) { h.Binding.Plan.RuntimeSHA256 = strings.Repeat("0", 64) },
		"startup":               func(h *firstHookHeld) { h.Binding.Plan.StartupSHA256 = "" },
		"intent":                func(h *firstHookHeld) { h.Binding.Intent.DeadlineBootNano++ },
		"lock-mode":             func(h *firstHookHeld) { h.Binding.Plan.Lock.Lock.Mode = 0100644 },
		"lock-ancestor":         func(h *firstHookHeld) { h.Binding.Plan.Lock.Parents[0].Identity.Mode = 0040777 },
		"gate-content":          func(h *firstHookHeld) { h.Binding.Plan.Gate.Content = []byte("changed") },
		"gate-mode":             func(h *firstHookHeld) { h.Binding.Plan.Gate.Identity.Mode = 0100644 },
		"inventory-inode":       func(h *firstHookHeld) { h.Binding.Plan.Hooks.Entries[0].Identity.Inode++ },
		"inventory-membership":  func(h *firstHookHeld) { h.Binding.Plan.Hooks.Entries = h.Binding.Plan.Hooks.Entries[1:] },
		"warning":               func(h *firstHookHeld) { h.Binding.Plan.Warnings = []string{"WARNING: forged\nline"} },
		"packet-schema":         func(h *firstHookHeld) { h.Observation.Peer.Request.Schema = "other" },
		"packet-ack":            func(h *firstHookHeld) { h.Observation.Peer.Request.Status = "ack" },
		"packet-phase":          func(h *firstHookHeld) { h.Observation.Peer.Request.Phase = "post-commit" },
		"helper-parent":         func(h *firstHookHeld) { h.Observation.Peer.Helper.ParentPID++ },
		"helper-original-alias": func(h *firstHookHeld) { h.Observation.Peer.Helper.PID = h.Binding.Intent.Keeper.PID },
		"helper-executable":     func(h *firstHookHeld) { h.Observation.Peer.Helper.Executable.Identity.Inode++ },
		"state-native":          func(h *firstHookHeld) { h.Observation.State.Native.Start++ },
		"world":                 func(h *firstHookHeld) { h.Observation.State.WorldSHA256 = strings.Repeat("0", 64) },
		"database":              func(h *firstHookHeld) { h.Observation.State.DatabaseSHA256 = strings.Repeat("0", 64) },
		"descriptor":            func(h *firstHookHeld) { h.Observation.State.DescriptorLock.Descriptor = "06" },
		"descriptor-inode":      func(h *firstHookHeld) { h.Observation.State.DescriptorLock.KernelDevice = "00:02:801" },
		"descriptor-lock":       func(h *firstHookHeld) { h.Observation.State.DescriptorLock.Lock.Inode++ },
		"descriptor-mount":      func(h *firstHookHeld) { h.Observation.State.DescriptorLock.MountID = 0 },
		"descriptor-info":       func(h *firstHookHeld) { h.Observation.State.DescriptorLock.InfoSHA256 = "" },
		"output-owner":          func(h *firstHookHeld) { h.Observation.Output.Native.Start++ },
		"named-output":          func(h *firstHookHeld) { h.Observation.Output.Output.Links = 1 },
		"output-mode":           func(h *firstHookHeld) { h.Observation.Output.Output.Mode = 0100644 },
		"output-size":           func(h *firstHookHeld) { h.Observation.Output.Output.Size = 1<<20 + 1 },
		"summary-version":       func(h *firstHookHeld) { h.Observation.Summary.Version = "5.00.2-r0" },
		"summary-package":       func(h *firstHookHeld) { h.Observation.Summary.PackageName = "other" },
		"summary-output":        func(h *firstHookHeld) { h.Observation.Summary.OutputSHA256 = strings.Repeat("0", 64) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			intent, _, receipts := firstHookFixture(t)
			var r firstHookReceipt
			if err := json.Unmarshal(receipts[8], &r); err != nil {
				t.Fatal(err)
			}
			change(r.Request.FirstHookHeld)
			rebindFirstHookHeld(r.Request.FirstHookHeld)
			receipts[8] = mustJSON(t, r)
			head := firstHookRechain(t, &intent, receipts)
			if err := validateArchiveChain(intent, head, receipts); err == nil {
				t.Fatal("Semantically changed held record accepted after all digest repairs")
			}
		})
	}
}
func TestFirstHookScopeRefusesUnsupportedPolicy(t *testing.T) {
	for _, name := range []string{"purpose", "schema", "resume", "ack", "erase", "missing", "producer", "descriptor", "arguments", "legacy-arguments", "absent-parent", "ancestor-mode", "extra-hook"} {
		t.Run(name, func(t *testing.T) {
			_, _, receipts := firstHookFixture(t)
			var first firstHookReceipt
			if err := json.Unmarshal(receipts[0], &first); err != nil {
				t.Fatal(err)
			}
			var s firstHookScope
			if err := json.Unmarshal(first.Request.Scope, &s); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "purpose":
				s.Purpose = "absent-service-image-fence-and-exact-restoration"
			case "schema":
				s.Schema = "syswarden-apk-removal-preparation-scope/v1"
			case "resume":
				s.NativeResume = false
			case "ack":
				s.HookAcknowledgment = true
			case "erase":
				s.PackageErase = true
			case "missing":
				s.FirstHook = nil
			case "producer":
				s.FirstHook.Producer = "other"
			case "descriptor":
				s.FirstHook.SourceDescriptor = 4
			case "arguments":
				s.FirstHook.NativeArguments = append(s.FirstHook.NativeArguments, "other")
			case "legacy-arguments":
				s.FirstHook.NativeArguments = []string{"/sbin/apk", "--no-network", "--interactive", "-v", "del", s.Selected.PackageName}
			case "absent-parent":
				s.FirstHook.Hooks.Entries[3].Absent = true
			case "ancestor-mode":
				s.FirstHook.Hooks.Entries[0].Identity.Mode = 0040777
			case "extra-hook":
				s.FirstHook.Hooks.Entries = append(s.FirstHook.Hooks.Entries, firstHookHostEntry{Path: "unknown"})
			}
			historical, _ := firstHookProfile(FirstHookIntentSchema)
			if err := validateFirstHookScope(s, historical); err == nil {
				t.Fatal("Unsupported scope accepted")
			}
		})
	}
}

func firstHookInspectionFixture(t *testing.T) (string, string) {
	t.Helper()
	intent, head, receipts := firstHookFixture(t)
	return writeFirstHookInspectionFixture(t, intent, FirstHookCommitSchema, head, receipts)
}

func writeFirstHookInspectionFixture(t *testing.T, intent Intent, commitSchema string, head []byte, receipts [][]byte) (string, string) {
	t.Helper()
	host := t.TempDir()
	catalogPath := filepath.Join(host, CatalogRoot)
	entry := filepath.Join(catalogPath, EntryName(1))
	archive := filepath.Join(entry, "archive")
	directoryFixture(t, archive)
	transaction := filepath.Join(archive, intent.Transaction)
	directoryFixture(t, transaction)
	writeFixture(t, filepath.Join(archive, "head.log"), head)
	for i, raw := range receipts {
		writeFixture(t, filepath.Join(transaction, fmt.Sprintf("receipt-%06d.json", i+1)), raw)
	}
	intent.Entry = 1
	intent.Archive = EntryName(1) + "/archive"
	intent.SourceRoot = identityPath(t, archive)
	intent.Objects = append(intent.Objects, Object{Path: intent.Transaction, Identity: identityPath(t, transaction)})
	intent.Objects = append(intent.Objects, Object{Path: "head.log", Identity: identityPath(t, filepath.Join(archive, "head.log")), SHA256: Digest(head)})
	for i, raw := range receipts {
		name := fmt.Sprintf("receipt-%06d.json", i+1)
		intent.Objects = append(intent.Objects, Object{Path: intent.Transaction + "/" + name, Identity: identityPath(t, filepath.Join(transaction, name)), SHA256: Digest(raw)})
	}
	sort.Slice(intent.Objects, func(i, j int) bool { return intent.Objects[i].Path < intent.Objects[j].Path })
	catalog := Catalog{Schema: CatalogSchema, Capacity: MaximumEntries, Directory: anchor(identityPath(t, catalogPath)), FirstTransaction: intent.Transaction}
	catalogRaw := mustJSON(t, catalog)
	writeFixture(t, filepath.Join(catalogPath, "catalog.json"), catalogRaw)
	intent.CatalogSHA256 = Digest(catalogRaw)
	intentRaw := mustJSON(t, intent)
	writeFixture(t, filepath.Join(entry, "intent.json"), intentRaw)
	commit := Commit{Schema: commitSchema, Entry: 1, IntentSHA256: Digest(intentRaw), ArchiveRoot: identityPath(t, archive), Outcome: FirstHookOutcome, NativeResume: true, TerminalReceiptSHA256: intent.TerminalReceiptSHA256}
	commitRaw := mustJSON(t, commit)
	writeFixture(t, filepath.Join(entry, "commit.json"), commitRaw)
	first := mustJSON(t, Head{Schema: HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: Digest(intentRaw)})
	second := mustJSON(t, Head{Schema: HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: Digest(first), RecordSHA256: Digest(commitRaw)})
	writeFixture(t, filepath.Join(catalogPath, "head.log"), append(first, second...))
	return host, catalogPath
}

func TestFirstHookCatalogInspectionAndStartupDebt(t *testing.T) {
	host, _ := firstHookInspectionFixture(t)
	if err := inspectFixture(host); err != nil {
		t.Fatal("Complete prospective catalog failed", err)
	}
	parent, err := os.OpenRoot(filepath.Join(host, "var/backups"))
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	catalog, err := parent.OpenRoot(filepath.Base(CatalogRoot))
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	file, err := catalog.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	directoryFixture(t, filepath.Join(host, firstHookRoot))
	directoryFixture(t, filepath.Dir(filepath.Join(host, firstHookGate)))
	writeFixture(t, filepath.Join(host, firstHookGate), []byte("retained gate\n"))
	got, err := inspectHeld(context.Background(), host, fixtureOwnerID(os.Geteuid()), fixtureOwnerID(os.Getegid()), parent, catalog, file)
	if err != nil || got.Entries != 1 {
		t.Fatal("Held inspection incorrectly requires abort or gate absence", err)
	}
	if _, err := file.Stat(); err != nil {
		t.Fatal("Held data inspection closed original descriptor", err)
	}
}
func TestFirstHookStartupRefusesBothFixedNames(t *testing.T) {
	for _, catalogPresent := range []bool{false, true} {
		for _, name := range []string{firstHookRoot, firstHookGate} {
			for _, kind := range []string{"file", "directory", "symlink"} {
				t.Run(fmt.Sprintf("catalog-%t/%s/%s", catalogPresent, name, kind), func(t *testing.T) {
					host := t.TempDir()
					if catalogPresent {
						host, _ = firstHookInspectionFixture(t)
					}
					if err := inspectFixture(host); err != nil {
						t.Fatal("Absent clean names refused", err)
					}
					target := filepath.Join(host, name)
					directoryFixture(t, filepath.Dir(target))
					switch kind {
					case "file":
						writeFixture(t, target, []byte("retained\n"))
					case "directory":
						directoryFixture(t, target)
					case "symlink":
						if err := os.Symlink("missing", target); err != nil {
							t.Fatal(err)
						}
					}
					if err := inspectFixture(host); err == nil {
						t.Fatal("Fixed first-hook object did not retain debt")
					}
				})
			}
		}
	}
	t.Run("ambiguous-ancestor", func(t *testing.T) {
		host := t.TempDir()
		if err := os.WriteFile(filepath.Join(host, "etc"), []byte("not a directory"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := inspectFixture(host); err == nil {
			t.Fatal("Ambiguous ancestor was treated as absence")
		}
	})
}

func TestFirstHookArchiveRejectsDetachedDigestsAndUnknownFields(t *testing.T) {
	for _, name := range []string{"intent-digest", "plan-digest", "handoff-digest", "peer-plan", "peer-handoff", "hooks-digest", "unknown-receipt-field"} {
		t.Run(name, func(t *testing.T) {
			intent, _, receipts := firstHookFixture(t)
			var r firstHookReceipt
			if err := json.Unmarshal(receipts[8], &r); err != nil {
				t.Fatal(err)
			}
			h := r.Request.FirstHookHeld
			switch name {
			case "intent-digest":
				h.Binding.IntentSHA256 = strings.Repeat("0", 64)
			case "plan-digest":
				h.Binding.PlanSHA256 = strings.Repeat("0", 64)
			case "handoff-digest":
				h.HandoffSHA256 = strings.Repeat("0", 64)
			case "peer-plan":
				h.Observation.Peer.Request.PlanSHA256 = strings.Repeat("0", 64)
			case "peer-handoff":
				h.Observation.Peer.Request.HandoffSHA256 = strings.Repeat("0", 64)
			case "hooks-digest":
				h.Observation.HooksSHA256 = strings.Repeat("0", 64)
			}
			receipts[8] = mustJSON(t, r)
			head := firstHookRechain(t, &intent, receipts)
			if name == "unknown-receipt-field" {
				receipts[8] = append([]byte("{\"unreviewed\":true,"), receipts[8][1:]...)
			}
			if err := validateArchiveChain(intent, head, receipts); err == nil {
				t.Fatal("Detached first-hook data accepted")
			}
		})
	}
}

const firstHookRecoveryFixture = `#!/bin/sh
# APK package script failures do not veto removal. Preserve a verified private
# recovery payload before any native transaction can remove its executables.
# Fresh launcher completion consumes only previously staged intent after APK
# commits its database. Neither operation activates host policy.
case "${1:-}" in
    pre-commit)
        exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
            /opt/syswarden/bin/syswarden-cli prepare-package-removal --retain-apk-payload
        ;;
    post-commit)
        # Native erase may remove the CLI before this hook. Absence grants no
        # completion and clears no pending launcher or removal evidence.
        [ ! -L /opt/syswarden/bin/syswarden-cli ] || exit 1
        [ -e /opt/syswarden/bin/syswarden-cli ] || exit 0
        exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
            /opt/syswarden/bin/syswarden-cli internal-apk-launchers --complete-fresh
        ;;
    *) exit 1 ;;
esac
`

func firstHookFixtureWithRecovery(t *testing.T, body []byte) (Intent, []byte, [][]byte) {
	t.Helper()
	intent, _, receipts := firstHookFixture(t)
	rows := make([]firstHookReceipt, len(receipts))
	for i, raw := range receipts {
		if err := json.Unmarshal(raw, &rows[i]); err != nil {
			t.Fatal(err)
		}
	}
	var scope firstHookScope
	if err := json.Unmarshal(rows[0].Request.Scope, &scope); err != nil {
		t.Fatal(err)
	}
	entry := firstHookHostEntry{Path: "etc/apk/commit_hooks.d/syswarden-recovery", Identity: Identity{Device: 2, Inode: 900, Mode: 0100755, Links: 1, Size: int64(len(body))}, Content: body}
	scope.FirstHook.Hooks.Entries = append(scope.FirstHook.Hooks.Entries, entry)
	sort.Slice(scope.FirstHook.Hooks.Entries, func(i, j int) bool {
		return scope.FirstHook.Hooks.Entries[i].Path < scope.FirstHook.Hooks.Entries[j].Path
	})
	scopeRaw := mustJSON(t, scope)
	intent.ScopeSHA256 = Digest(scopeRaw)
	rows[0].Request.Scope = bytes.TrimSuffix(scopeRaw, []byte{'\n'})
	rows[0].Request.Invocation.Approval = intent.ScopeSHA256
	hook := rows[7].Request.FirstHookIntent
	hook.ScopeSHA256 = intent.ScopeSHA256
	hook.HooksBeforeSHA256 = firstHookDigest(scope.FirstHook.Hooks)
	held := rows[8].Request.FirstHookHeld
	held.Binding.Intent = *hook
	held.Binding.Plan.Hooks.Entries = append(held.Binding.Plan.Hooks.Entries, entry)
	sort.Slice(held.Binding.Plan.Hooks.Entries, func(i, j int) bool {
		return held.Binding.Plan.Hooks.Entries[i].Path < held.Binding.Plan.Hooks.Entries[j].Path
	})
	rebindFirstHookHeld(held)
	for i := range rows {
		rows[i].ScopeSHA256 = intent.ScopeSHA256
		receipts[i] = mustJSON(t, rows[i])
	}
	head := firstHookRechain(t, &intent, receipts)
	return intent, head, receipts
}
func TestFirstHookArchiveRecognizesExactRecoveryHookBytes(t *testing.T) {
	if Digest([]byte(firstHookRecoveryFixture)) != firstHookCurrentRecoverySHA256 {
		t.Fatal("Recognized public hook fixture drifted")
	}
	intent, head, receipts := firstHookFixtureWithRecovery(t, []byte(firstHookRecoveryFixture))
	if err := validateArchiveChain(intent, head, receipts); err != nil {
		t.Fatal("Recognized existing hook refused", err)
	}
	intent, head, receipts = firstHookFixtureWithRecovery(t, []byte("#!/bin/sh\nexit 0\n"))
	if err := validateArchiveChain(intent, head, receipts); err == nil {
		t.Fatal("Foreign hook body accepted after recomputing scope, approval, plan, handoff and complete chain")
	}
}

func firstHookRepositoriesFixture(t *testing.T, change func(*firstHookScope, []firstHookReceipt)) (Intent, []byte, [][]byte) {
	t.Helper()
	intent, _, receipts := firstHookFixture(t)
	rows := make([]firstHookReceipt, len(receipts))
	binding := &firstHookRepositoryBinding{
		Descriptor: 8, Identity: Identity{Device: 2, Inode: 840, Mode: 0100400, ModifiedSec: 1, ChangedSec: 1},
		SHA256: Digest(nil), Seals: 0x2f,
	}
	for i, raw := range receipts {
		if err := json.Unmarshal(raw, &rows[i]); err != nil {
			t.Fatal(err)
		}
		rows[i].Schema = "syswarden-apk-removal-preparation-receipt/v3"
		rows[i].Request.Schema = "syswarden-apk-removal-preparation-request/v3"
		rows[i].OriginalRepositories = binding
	}

	var scope firstHookScope
	if err := json.Unmarshal(rows[0].Request.Scope, &scope); err != nil {
		t.Fatal(err)
	}
	scope.Schema = "syswarden-apk-removal-preparation-scope/v3"
	scope.FirstHook.Producer = "original-supervisor-fd3-interpreter-fd8-empty-repositories-and-abort/v2"
	scope.FirstHook.NativeArguments = []string{"/sbin/apk", "--no-network", "--no-logfile", "--no-cache", "--repositories-file=/proc/self/fd/8", "--uvol-manager=none", "--interactive", "-v", "del", scope.Selected.PackageName}
	hook := rows[7].Request.FirstHookIntent
	hook.Schema, hook.Repositories = "syswarden-apk-removal-first-hook-intent/v2", binding
	held := rows[8].Request.FirstHookHeld
	held.Schema = "syswarden-apk-removal-first-hook-held/v2"
	held.Binding.Schema = "syswarden-apk-removal-first-hook-binding/v2"
	held.Binding.Plan.Repositories = binding
	held.Observation.Repositories = binding
	// Native fdinfo supplies the superblock display. The stat device can
	// identify a different subvolume and remains bound in the lock identities.
	held.Observation.State.DescriptorLock.KernelDevice = "00:10a"
	if change != nil {
		change(&scope, rows)
	}

	intent.Schema = EmptyRepositoriesIntentSchema
	scopeRaw := mustJSON(t, scope)
	intent.ScopeSHA256 = Digest(scopeRaw)
	rows[0].Request.Scope = bytes.TrimSuffix(scopeRaw, []byte{'\n'})
	rows[0].Request.Invocation.Approval = intent.ScopeSHA256
	hook.ScopeSHA256 = intent.ScopeSHA256
	held.Binding.Intent = *hook
	rebindFirstHookHeld(held)
	for i := range rows {
		rows[i].ScopeSHA256 = intent.ScopeSHA256
		receipts[i] = mustJSON(t, rows[i])
	}
	head := firstHookRechain(t, &intent, receipts)
	return intent, head, receipts
}

func TestFirstHookEmptyRepositoriesGeneration(t *testing.T) {
	intent, head, receipts := firstHookRepositoriesFixture(t, nil)
	if err := validateArchiveChain(intent, head, receipts); err != nil {
		t.Fatal("Complete empty repositories generation refused", err)
	}
	host, _ := writeFirstHookInspectionFixture(t, intent, EmptyRepositoriesCommitSchema, head, receipts)
	if err := inspectFixture(host); err != nil {
		t.Fatal("Complete empty repositories catalog refused", err)
	}
	mixed, _ := writeFirstHookInspectionFixture(t, intent, FirstHookCommitSchema, head, receipts)
	if err := inspectFixture(mixed); err == nil {
		t.Fatal("Empty repositories intent accepted with historical commit")
	}
	historical, oldHead, oldReceipts := firstHookFixture(t)
	if historical.ScopeSHA256 == intent.ScopeSHA256 {
		t.Fatal("The two native profiles share an approval digest")
	}
	historical.Schema = EmptyRepositoriesIntentSchema
	if err := validateArchiveChain(historical, oldHead, oldReceipts); err == nil {
		t.Fatal("Historical chain relabeled as empty repositories evidence")
	}
	intent.Schema = FirstHookIntentSchema
	if err := validateArchiveChain(intent, head, receipts); err == nil {
		t.Fatal("Empty repositories chain relabeled as historical evidence")
	}
}

func TestFirstHookEmptyRepositoriesRejectsReboundChanges(t *testing.T) {
	changes := map[string]func(*firstHookScope, []firstHookReceipt){
		"old-scope": func(s *firstHookScope, _ []firstHookReceipt) { s.Schema = "syswarden-apk-removal-preparation-scope/v2" },
		"old-producer": func(s *firstHookScope, _ []firstHookReceipt) {
			s.FirstHook.Producer = "original-supervisor-fd3-interpreter-and-abort/v1"
		},
		"nine-arguments": func(s *firstHookScope, _ []firstHookReceipt) {
			s.FirstHook.NativeArguments = append(s.FirstHook.NativeArguments[:4], s.FirstHook.NativeArguments[5:]...)
		},
		"other-argument": func(s *firstHookScope, _ []firstHookReceipt) {
			s.FirstHook.NativeArguments[4] = "--repositories-file=/dev/null"
		},
		"old-receipt": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[15].Schema = "syswarden-apk-removal-preparation-receipt/v2"
		},
		"old-request": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[7].Request.Schema = "syswarden-apk-removal-preparation-request/v2"
		},
		"old-intent": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[7].Request.FirstHookIntent.Schema = "syswarden-apk-removal-first-hook-intent/v1"
		},
		"old-binding": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Binding.Schema = "syswarden-apk-removal-first-hook-binding/v1"
		},
		"old-held": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Schema = "syswarden-apk-removal-first-hook-held/v1"
		},
		"missing-original":       func(_ *firstHookScope, rows []firstHookReceipt) { rows[0].OriginalRepositories = nil },
		"missing-later-original": func(_ *firstHookScope, rows []firstHookReceipt) { rows[15].OriginalRepositories = nil },
		"missing-intent-binding": func(_ *firstHookScope, rows []firstHookReceipt) { rows[7].Request.FirstHookIntent.Repositories = nil },
		"missing-plan-binding": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Binding.Plan.Repositories = nil
		},
		"missing-observation-binding": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Observation.Repositories = nil
		},
		"replaced-after-stop": func(_ *firstHookScope, rows []firstHookReceipt) {
			replacement := *rows[0].OriginalRepositories
			replacement.Identity.Inode++
			rows[7].Request.FirstHookIntent.Repositories = &replacement
			rows[8].Request.FirstHookHeld.Binding.Plan.Repositories = &replacement
			rows[8].Request.FirstHookHeld.Observation.Repositories = &replacement
		},
		"replaced-while-held": func(_ *firstHookScope, rows []firstHookReceipt) {
			replacement := *rows[0].OriginalRepositories
			replacement.Identity.Inode++
			rows[8].Request.FirstHookHeld.Observation.Repositories = &replacement
		},
		"descriptor": func(_ *firstHookScope, rows []firstHookReceipt) { rows[0].OriginalRepositories.Descriptor++ },
		"digest": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[0].OriginalRepositories.SHA256 = Digest([]byte("x"))
		},
		"size":  func(_ *firstHookScope, rows []firstHookReceipt) { rows[0].OriginalRepositories.Identity.Size++ },
		"seals": func(_ *firstHookScope, rows []firstHookReceipt) { rows[0].OriginalRepositories.Seals |= 0x10 },
		"mode":  func(_ *firstHookScope, rows []firstHookReceipt) { rows[0].OriginalRepositories.Identity.Mode = 0100600 },
		"links": func(_ *firstHookScope, rows []firstHookReceipt) { rows[0].OriginalRepositories.Identity.Links++ },
		"uid":   func(_ *firstHookScope, rows []firstHookReceipt) { rows[0].OriginalRepositories.Identity.UID++ },
		"time": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[0].OriginalRepositories.Identity.ModifiedNS = 1_000_000_000
		},
		"snapshot-alias": func(_ *firstHookScope, rows []firstHookReceipt) {
			b := rows[0].OriginalRepositories
			b.Identity.Device, b.Identity.Inode = rows[0].Original.SnapshotIdentity.Device, rows[0].Original.SnapshotIdentity.Inode
		},
		"lock-descriptor-alias": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Observation.State.DescriptorLock.Descriptor = "8"
		},
		"lock-descriptor-stdio": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Observation.State.DescriptorLock.Descriptor = "2"
		},
		"lock-descriptor-out-of-range": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Observation.State.DescriptorLock.Descriptor = "256"
		},
		"lock-stat-device": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Observation.State.DescriptorLock.Lock.Device++
		},
		"lock-stat-inode": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Observation.State.DescriptorLock.Lock.Inode++
		},
		"lock-state-and-descriptor-substitution": func(_ *firstHookScope, rows []firstHookReceipt) {
			state := &rows[8].Request.FirstHookHeld.Observation.State
			state.Lock.Inode++
			state.DescriptorLock.Lock = state.Lock
		},
		"output-alias": func(_ *firstHookScope, rows []firstHookReceipt) {
			output := &rows[8].Request.FirstHookHeld.Observation.Output.Output
			output.Device, output.Inode = rows[0].OriginalRepositories.Identity.Device, rows[0].OriginalRepositories.Identity.Inode
		},
		"warning": func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Binding.Plan.Warnings = []string{"WARNING: unexpected input"}
		},
	}
	for _, display := range []string{"00:02:800", "00", "00:2", "00:002", "00:0A", "00:+a", "00:0x2", "00:100000000", ":02"} {
		changes["kernel-device-"+display] = func(_ *firstHookScope, rows []firstHookReceipt) {
			rows[8].Request.FirstHookHeld.Observation.State.DescriptorLock.KernelDevice = display
		}
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			intent, head, receipts := firstHookRepositoriesFixture(t, change)
			if err := validateArchiveChain(intent, head, receipts); err == nil {
				t.Fatal("Rebound empty repositories record accepted")
			}
		})
	}
}
