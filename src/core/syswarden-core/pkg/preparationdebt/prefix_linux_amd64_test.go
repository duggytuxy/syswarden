//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// These archives are inspection data, not original live recovery owners.
func prefixDataFixture(t *testing.T, count int) (Intent, []byte, [][]byte) {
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
	var rows [3]image
	for i := range rows {
		rows[i] = scope.Images[i].Original
	}
	receipts := append([][]byte(nil), full[:1+2*count]...)
	for i := 0; i < count; i++ {
		var fenced archivedReceipt
		if err := canonical(full[2+2*i], &fenced); err != nil {
			t.Fatal(err)
		}
		rows[i] = *fenced.Request.Image
	}
	appendReceipt := func(operation string, index int, terminal bool) {
		request := archivedPrefixRequest{Schema: "syswarden-apk-preparation-prefix-request/v1", Operation: operation, Challenge: fmt.Sprintf("%064x", 100+len(receipts)), Count: count, Index: index, Images: rows}
		receipt := archivedPrefixReceipt{Schema: "syswarden-apk-preparation-prefix-receipt/v1", Transaction: intent.Transaction, ScopeSHA256: intent.ScopeSHA256, Original: first.Original, Request: request, TerminalRestoration: terminal}
		receipts = append(receipts, mustJSON(t, receipt))
	}
	appendReceipt("prefix-begin", -1, false)
	for i := count - 1; i >= 0; i-- {
		appendReceipt("prefix-restore-intent", i, false)
		rows[i].Identity.Mode = scope.Images[i].Original.Identity.Mode
		rows[i].Identity.ChangedSec++
		appendReceipt("prefix-restored", i, false)
	}
	appendReceipt("prefix-terminal", -1, true)
	intent.Schema = PrefixIntentSchema
	intent.PrefixCount = count
	head := rechainPrefixData(t, &intent, receipts)
	return intent, head, receipts
}
func rechainPrefixData(t *testing.T, intent *Intent, receipts [][]byte) []byte {
	t.Helper()
	previous := ""
	for i, raw := range receipts {
		var header struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			t.Fatal(err)
		}
		if header.Schema == "syswarden-apk-removal-preparation-receipt/v1" {
			var r archivedReceipt
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			r.Sequence = uint64(i + 1)
			r.PreviousSHA256 = previous
			r.Request.Sequence = r.Sequence
			r.Request.PreviousSHA256 = previous
			receipts[i] = mustJSON(t, r)
		} else {
			var r archivedPrefixReceipt
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			r.Sequence = uint64(i + 1)
			r.PreviousSHA256 = previous
			r.Request.Sequence = r.Sequence
			r.Request.PreviousSHA256 = previous
			receipts[i] = mustJSON(t, r)
		}
		previous = Digest(receipts[i])
	}
	return noEffectDataHead(t, intent, receipts)
}
func TestPrefixArchiveRequiresDistinctExactSevenElevenOrFifteenDataProfile(t *testing.T) {
	for _, count := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			intent, head, receipts := prefixDataFixture(t, count)
			if len(receipts) != 3+4*count {
				t.Fatal("wrong receipt count")
			}
			if err := validateArchiveChain(intent, head, receipts); err != nil {
				t.Fatal(err)
			}
			for _, schema := range []string{IntentSchema, NoEffectIntentSchema} {
				copy := intent
				copy.Schema = schema
				copy.PrefixCount = 0
				if err := validateArchiveChain(copy, head, receipts); err == nil {
					t.Fatal("prefix replaced other profile")
				}
			}
			for _, n := range []int{0, 4, count%3 + 1} {
				copy := intent
				copy.PrefixCount = n
				if err := validateArchiveChain(copy, head, receipts); err == nil {
					t.Fatal("changed prefix count accepted")
				}
			}
			for _, cut := range []int{1, len(receipts) - 1} {
				copy := intent
				short := append([][]byte(nil), receipts[:cut]...)
				shortHead := rechainPrefixData(t, &copy, short)
				if err := validateArchiveChain(copy, shortHead, short); err == nil {
					t.Fatal("truncated prefix accepted")
				}
			}
		})
	}
	for _, schema := range []string{IntentSchema, NoEffectIntentSchema} {
		intent, head, receipts := fixtureChain(t)
		if schema == NoEffectIntentSchema {
			intent, head, receipts = noEffectDataFixture(t)
		}
		intent.Schema = PrefixIntentSchema
		intent.PrefixCount = 1
		if err := validateArchiveChain(intent, head, receipts); err == nil {
			t.Fatal("foreign profile adopted as prefix")
		}
	}
}
func TestPrefixArchiveRefusesRehashedSemanticChanges(t *testing.T) {
	cases := []string{"begin-suffix", "restore-suffix", "forward-order", "changed-mode", "changed-content", "changed-inode", "changed-mtime", "early-terminal", "missing-terminal", "wrong-count", "snapshot", "scope", "resume", "erase", "hook-ack", "challenge-replay", "original-gap", "original-authorization", "missing-invocation", "missing-snapshot", "missing-services"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			intent, _, receipts := prefixDataFixture(t, 2)
			var first archivedReceipt
			if err := canonical(receipts[0], &first); err != nil {
				t.Fatal(err)
			}
			var begin, restore, restored, terminal archivedPrefixReceipt
			for _, pair := range []struct {
				n int
				p *archivedPrefixReceipt
			}{{5, &begin}, {6, &restore}, {7, &restored}, {10, &terminal}} {
				if err := canonical(receipts[pair.n], pair.p); err != nil {
					t.Fatal(err)
				}
			}
			switch name {
			case "begin-suffix":
				begin.Request.Images[2].Identity.ChangedSec++
			case "restore-suffix":
				restore.Request.Images[2].Identity.Mode = 0100640
			case "forward-order":
				restore.Request.Index = 0
			case "changed-mode":
				restored.Request.Images[1].Identity.Mode = 0100777
			case "changed-content":
				restored.Request.Images[1].SHA256 = strings.Repeat("f", 64)
			case "changed-inode":
				restored.Request.Images[1].Identity.Inode++
			case "changed-mtime":
				restored.Request.Images[1].Identity.ModifiedSec++
			case "early-terminal":
				begin.TerminalRestoration = true
			case "missing-terminal":
				terminal.TerminalRestoration = false
			case "wrong-count":
				begin.Request.Count = 1
			case "snapshot":
				begin.Original.SnapshotSHA256 = strings.Repeat("f", 64)
			case "scope":
				begin.ScopeSHA256 = strings.Repeat("f", 64)
			case "resume":
				begin.NativeResume = true
			case "erase":
				begin.PackageErase = true
			case "hook-ack":
				begin.HookAcknowledgment = true
			case "challenge-replay":
				begin.Request.Challenge = first.Request.Challenge
			case "original-gap", "original-authorization":
				var old archivedReceipt
				if err := canonical(receipts[4], &old); err != nil {
					t.Fatal(err)
				}
				if name == "original-gap" {
					old.Request.Index = 2
				} else {
					old.Request.Operation = "fence-intent"
				}
				receipts[4] = mustJSON(t, old)
			case "missing-invocation":
				first.Request.Invocation = nil
			case "missing-snapshot":
				first.Original = archivedOriginal{}
			case "missing-services":
				var scope archivedScope
				if err := canonical(append(bytes.Clone(first.Request.Scope), '\n'), &scope); err != nil {
					t.Fatal(err)
				}
				scope.Services = archivedServices{}
				raw := mustJSON(t, scope)
				intent.ScopeSHA256 = Digest(raw)
				first.Request.Scope = bytes.TrimSuffix(raw, []byte{'\n'})
				first.Request.Invocation.Approval = intent.ScopeSHA256
			}
			receipts[0] = mustJSON(t, first)
			receipts[5] = mustJSON(t, begin)
			receipts[6] = mustJSON(t, restore)
			receipts[7] = mustJSON(t, restored)
			receipts[10] = mustJSON(t, terminal)
			// Propagate malformed original binding fields through every rehashed row, so
			// rejection cannot depend merely on an inconsistent subsequent copy.
			if name == "missing-snapshot" || name == "missing-services" {
				for i, raw := range receipts {
					if i <= 4 {
						var r archivedReceipt
						if err := json.Unmarshal(raw, &r); err != nil {
							t.Fatal(err)
						}
						r.Original = first.Original
						r.ScopeSHA256 = intent.ScopeSHA256
						receipts[i] = mustJSON(t, r)
					} else {
						var r archivedPrefixReceipt
						if err := json.Unmarshal(raw, &r); err != nil {
							t.Fatal(err)
						}
						r.Original = first.Original
						r.ScopeSHA256 = intent.ScopeSHA256
						receipts[i] = mustJSON(t, r)
					}
				}
			}
			head := rechainPrefixData(t, &intent, receipts)
			if err := validateArchiveChain(intent, head, receipts); err == nil {
				t.Fatal("rehashed semantic substitution accepted")
			}
		})
	}
}
func TestPrefixCatalogCompleteDataOnlyInspection(t *testing.T) {
	for _, count := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			host := t.TempDir()
			catalogPath := filepath.Join(host, CatalogRoot)
			entry := filepath.Join(catalogPath, EntryName(1))
			archive := filepath.Join(entry, "archive")
			directoryFixture(t, archive)
			intent, head, receipts := prefixDataFixture(t, count)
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
			commit := Commit{Schema: PrefixCommitSchema, Entry: 1, IntentSHA256: Digest(intentRaw), ArchiveRoot: identityPath(t, archive), Outcome: "settled-prefix-restoration-archived", TerminalReceiptSHA256: intent.TerminalReceiptSHA256}
			publish := func() {
				raw := mustJSON(t, commit)
				writeFixture(t, filepath.Join(entry, "commit.json"), raw)
				first := mustJSON(t, Head{Schema: HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: Digest(intentRaw)})
				second := mustJSON(t, Head{Schema: HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: Digest(first), RecordSHA256: Digest(raw)})
				writeFixture(t, filepath.Join(catalogPath, "head.log"), append(first, second...))
			}
			publish()
			if err := inspectFixture(host); err != nil {
				t.Fatal(err)
			}
			commit.Schema = CommitSchema
			commit.Outcome = "exact-restoration-archived"
			publish()
			if err := inspectFixture(host); err == nil {
				t.Fatal("prefix adopted full-restoration outcome")
			}
		})
	}
}
