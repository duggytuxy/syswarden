//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func noEffectDataFixture(t *testing.T) (Intent, []byte, [][]byte) {
	t.Helper()
	intent, _, full := fixtureChain(t)
	var first archivedReceipt
	if err := canonical(full[0], &first); err != nil {
		t.Fatal(err)
	}
	var scope archivedScope
	if err := canonical(append(bytes.Clone(first.Request.Scope), '\n'), &scope); err != nil {
		t.Fatal(err)
	}
	request := archivedNoEffectRequest{Schema: "syswarden-apk-preparation-no-effect-request/v1", Operation: "no-effect-terminal", Challenge: strings.Repeat("f", 64), Sequence: 2, PreviousSHA256: Digest(full[0])}
	for i := range request.Images {
		request.Images[i] = scope.Images[i].Original
	}
	terminal := archivedNoEffectReceipt{Schema: "syswarden-apk-preparation-no-effect-receipt/v1", Transaction: intent.Transaction, Sequence: 2, PreviousSHA256: request.PreviousSHA256, ScopeSHA256: intent.ScopeSHA256, Original: first.Original, Request: request, Outcome: "unchanged-images-no-effects"}
	receipts := [][]byte{full[0], mustJSON(t, terminal)}
	intent.Schema = NoEffectIntentSchema
	head := noEffectDataHead(t, &intent, receipts)
	return intent, head, receipts
}
func noEffectDataHead(t *testing.T, intent *Intent, receipts [][]byte) []byte {
	t.Helper()
	var head []byte
	previous := ""
	for i, raw := range receipts {
		head = append(head, mustJSON(t, archivedHead{Schema: "syswarden-apk-removal-preparation-head/v1", Transaction: intent.Transaction, Sequence: uint64(i + 1), PreviousSHA256: previous, ReceiptSHA256: Digest(raw)})...)
		previous = Digest(raw)
	}
	intent.HeadSHA256 = Digest(head)
	intent.TerminalReceiptSHA256 = previous
	return head
}
func TestNoEffectArchiveDistinctDataProfile(t *testing.T) {
	intent, head, receipts := noEffectDataFixture(t)
	if err := validateArchiveChain(intent, head, receipts); err != nil {
		t.Fatal(err)
	}
	full := intent
	full.Schema = IntentSchema
	if err := validateArchiveChain(full, head, receipts); err == nil {
		t.Fatal("short chain replaced full restoration")
	}
	full, fullHead, fullReceipts := fixtureChain(t)
	full.Schema = NoEffectIntentSchema
	if err := validateArchiveChain(full, fullHead, fullReceipts); err == nil {
		t.Fatal("full effect chain became no-effect")
	}
	mutations := map[string]func(*archivedNoEffectReceipt){
		"changed-mode":     func(v *archivedNoEffectReceipt) { v.Request.Images[0].Identity.Mode = 0100640 },
		"changed-time":     func(v *archivedNoEffectReceipt) { v.Request.Images[1].Identity.ChangedNS++ },
		"changed-inode":    func(v *archivedNoEffectReceipt) { v.Request.Images[2].Identity.Inode++ },
		"changed-content":  func(v *archivedNoEffectReceipt) { v.Request.Images[0].SHA256 = strings.Repeat("0", 64) },
		"snapshot":         func(v *archivedNoEffectReceipt) { v.Original.SnapshotSHA256 = strings.Repeat("0", 64) },
		"scope":            func(v *archivedNoEffectReceipt) { v.ScopeSHA256 = strings.Repeat("0", 64) },
		"schema":           func(v *archivedNoEffectReceipt) { v.Schema = "syswarden-apk-removal-preparation-receipt/v1" },
		"effect-operation": func(v *archivedNoEffectReceipt) { v.Request.Operation = "fence-intent" },
		"outcome":          func(v *archivedNoEffectReceipt) { v.Outcome = "exact-restoration" },
		"resume":           func(v *archivedNoEffectReceipt) { v.NativeResume = true },
		"erase":            func(v *archivedNoEffectReceipt) { v.PackageErase = true },
		"hook-ack":         func(v *archivedNoEffectReceipt) { v.HookAcknowledgment = true },
		"sequence":         func(v *archivedNoEffectReceipt) { v.Sequence = 3; v.Request.Sequence = 3 },
		"previous": func(v *archivedNoEffectReceipt) {
			v.PreviousSHA256 = strings.Repeat("0", 64)
			v.Request.PreviousSHA256 = v.PreviousSHA256
		},
		"reused-challenge": func(v *archivedNoEffectReceipt) {
			var first archivedReceipt
			if err := canonical(receipts[0], &first); err != nil {
				t.Fatal(err)
			}
			v.Request.Challenge = first.Request.Challenge
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			var terminal archivedNoEffectReceipt
			if err := canonical(receipts[1], &terminal); err != nil {
				t.Fatal(err)
			}
			mutate(&terminal)
			changed := [][]byte{receipts[0], mustJSON(t, terminal)}
			copy := intent
			changedHead := noEffectDataHead(t, &copy, changed)
			if err := validateArchiveChain(copy, changedHead, changed); err == nil {
				t.Fatal("rehashed semantic substitution accepted")
			}
		})
	}
}

func TestNoEffectCatalogCompleteDataOnlyInspection(t *testing.T) {
	host := t.TempDir()
	catalogPath := filepath.Join(host, CatalogRoot)
	entry := filepath.Join(catalogPath, EntryName(1))
	archive := filepath.Join(entry, "archive")
	directoryFixture(t, archive)
	intent, head, receipts := noEffectDataFixture(t)
	transaction := filepath.Join(archive, intent.Transaction)
	directoryFixture(t, transaction)
	writeFixture(t, filepath.Join(archive, "head.log"), head)
	for i, raw := range receipts {
		writeFixture(t, filepath.Join(transaction, fmt.Sprintf("receipt-%06d.json", i+1)), raw)
	}
	intent.Entry = 1
	intent.Archive = EntryName(1) + "/archive"
	intent.SourceRoot = identityPath(t, archive)
	intent.Objects = []Object{{Path: intent.Transaction, Identity: identityPath(t, transaction)}, {Path: "head.log", Identity: identityPath(t, filepath.Join(archive, "head.log")), SHA256: Digest(head)}}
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
	commit := Commit{Schema: NoEffectCommitSchema, Entry: 1, IntentSHA256: Digest(intentRaw), ArchiveRoot: identityPath(t, archive), Outcome: "no-effect-abort-archived", TerminalReceiptSHA256: intent.TerminalReceiptSHA256}
	publishCommit := func() {
		raw := mustJSON(t, commit)
		writeFixture(t, filepath.Join(entry, "commit.json"), raw)
		first := mustJSON(t, Head{Schema: HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: Digest(intentRaw)})
		second := mustJSON(t, Head{Schema: HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: Digest(first), RecordSHA256: Digest(raw)})
		writeFixture(t, filepath.Join(catalogPath, "head.log"), append(first, second...))
	}
	publishCommit()
	if err := inspectFixture(host); err != nil {
		t.Fatal(err)
	}
	commit.Schema = CommitSchema
	commit.Outcome = "exact-restoration-archived"
	publishCommit()
	if err := inspectFixture(host); err == nil {
		t.Fatal("no-effect evidence adopted full restoration outcome")
	}
}

func TestNoEffectArchiveRejectsRehashedInitialBinding(t *testing.T) {
	for _, name := range []string{"missing-invocation", "missing-snapshot", "wrong-purpose", "missing-services", "missing-selection"} {
		t.Run(name, func(t *testing.T) {
			intent, _, receipts := noEffectDataFixture(t)
			var first archivedReceipt
			var terminal archivedNoEffectReceipt
			if err := canonical(receipts[0], &first); err != nil {
				t.Fatal(err)
			}
			if err := canonical(receipts[1], &terminal); err != nil {
				t.Fatal(err)
			}
			var scope archivedScope
			if err := canonical(append(bytes.Clone(first.Request.Scope), '\n'), &scope); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "missing-invocation":
				first.Request.Invocation = nil
			case "missing-snapshot":
				first.Original = archivedOriginal{}
			case "wrong-purpose":
				scope.Purpose = "other"
			case "missing-services":
				scope.Services = archivedServices{}
			case "missing-selection":
				scope.Selected = archivedSelected{}
			}
			scopeRaw := mustJSON(t, scope)
			intent.ScopeSHA256 = Digest(scopeRaw)
			first.ScopeSHA256 = intent.ScopeSHA256
			first.Request.Scope = bytes.TrimSuffix(scopeRaw, []byte{'\n'})
			if first.Request.Invocation != nil {
				first.Request.Invocation.Approval = intent.ScopeSHA256
			}
			receipts[0] = mustJSON(t, first)
			terminal.Original = first.Original
			terminal.ScopeSHA256 = intent.ScopeSHA256
			terminal.PreviousSHA256 = Digest(receipts[0])
			terminal.Request.PreviousSHA256 = terminal.PreviousSHA256
			receipts[1] = mustJSON(t, terminal)
			head := noEffectDataHead(t, &intent, receipts)
			if err := validateArchiveChain(intent, head, receipts); err == nil {
				t.Fatal("rehashed malformed initial binding was accepted")
			}
		})
	}
}
