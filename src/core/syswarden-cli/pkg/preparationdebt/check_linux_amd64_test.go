//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// These fixtures are filesystem inspection data, not live retirement owners.
// They cannot call a preparation effect, construct a supervisor or grant ACK.
func fixtureChain(t *testing.T) (Intent, []byte, [][]byte) {
	t.Helper()
	tx := "attempt-" + strings.Repeat("a", 64)
	scope := archivedScope{Schema: "syswarden-apk-removal-preparation-scope/v1", Purpose: "absent-service-image-fence-and-exact-restoration", BootID: "00000001-0001-0001-0001-000000000001", Selected: archivedSelected{"syswarden-base", "v5.00.1", "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="}, SourceVersion: "v5.00.1", ManifestSHA256: strings.Repeat("b", 64), SignatureSHA256: strings.Repeat("c", 64), ArchiveSHA256: strings.Repeat("d", 64), ActivationAbsence: strings.Repeat("e", 64)}
	for i, path := range []string{"opt/syswarden/bin/syswarden-cli", "opt/syswarden/bin/syswarden-tui", "opt/syswarden/bin/syswarden-core"} {
		scope.Images = append(scope.Images, scopedImage{Path: path, Original: image{Identity: Identity{Device: 2, Inode: uint64(100 + i), Mode: 0100750, Links: 1, Size: 128, ModifiedSec: 1, ChangedSec: 1}, SHA256: strings.Repeat(fmt.Sprint(i+1), 64)}, FencedMode: 0100640})
	}

	for i, want := range runtimeProfile {
		scope.Runtime = append(scope.Runtime, archivedRuntime{want.path, image{Identity: Identity{Device: 2, Inode: uint64(200 + i), Mode: 0100755, Links: 1, Size: want.size}, SHA256: want.sha}})
	}
	scope.World = archivedPayload{Path: "etc/apk/world", Identity: Identity{Device: 2, Inode: 300, Mode: 0100644, Links: 1, Size: 64}, SHA256: strings.Repeat("4", 64)}
	scope.Database = archivedPayload{Path: "lib/apk/db/installed", Identity: Identity{Device: 2, Inode: 301, Mode: 0100644, Links: 1, Size: 512}, SHA256: strings.Repeat("5", 64)}
	for _, row := range []*archivedPayload{&scope.World, &scope.Database} {
		raw, err := hex.DecodeString(row.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		row.NativeSHA1 = "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA="
		row.NativeSHA256160 = "Q1" + base64.StdEncoding.EncodeToString(raw[:20])
	}
	scope.Services.EngineSHA256 = strings.Repeat("6", 64)
	for _, service := range []string{"syswarden-core", "syswarden-firewall"} {
		for _, prefix := range []string{"etc/init.d/", "etc/conf.d/", "run/openrc/exclusive/", "run/openrc/daemons/", "run/openrc/options/"} {
			scope.Services.Inputs = append(scope.Services.Inputs, archivedServiceInput{Path: prefix + service, Kind: "absent", ContentSHA256: Digest(nil)})
		}
	}
	for _, name := range []string{"run/syswarden-core.pid", "run/syswarden-core.sock", "run/syswarden-firewall.lock"} {
		scope.Services.Inputs = append(scope.Services.Inputs, archivedServiceInput{Path: name, Kind: "absent", ContentSHA256: Digest(nil)})
	}
	scope.Services.Inputs = append(scope.Services.Inputs, archivedServiceInput{Path: "run/openrc/exclusive/membership", Kind: "membership", ContentSHA256: Digest(nil)})
	sort.Slice(scope.Services.Inputs, func(i, j int) bool { return scope.Services.Inputs[i].Path < scope.Services.Inputs[j].Path })
	scopeRaw := mustJSON(t, scope)
	scopeSHA := Digest(scopeRaw)
	creator := archivedProcess{PID: 10, ParentPID: 9, Start: 100, Executable: scope.Images[0].Original}
	external := scope.Images[0].Original
	external.Identity.Inode = 400
	external.Identity.Mode = 0100500
	keeper := archivedProcess{PID: 11, ParentPID: 10, Start: 101, Executable: external}
	supervisor := archivedProcess{PID: 12, ParentPID: 11, Start: 102, Executable: external}
	native := archivedProcess{PID: 13, ParentPID: 12, Start: 103, Executable: scope.Runtime[1].File}
	invocation := archivedInvocation{Schema: "syswarden-apk-removal-preparation-invocation/v1", Operation: "apply", Approval: scopeSHA, Challenge: strings.Repeat("7", 64), BootID: scope.BootID, Creator: creator, Selected: scope.Selected, Version: scope.SourceVersion, ManifestSHA256: scope.ManifestSHA256, SignatureSHA256: scope.SignatureSHA256, ArchiveSHA256: scope.ArchiveSHA256, CLISHA256: scope.Images[0].Original.SHA256, DeadlineBootNano: 1}
	original := archivedOriginal{Schema: "syswarden-apk-removal-stopped-original-offer/v1", Challenge: strings.Repeat("8", 64), BootstrapChallenge: strings.Repeat("9", 64), StopChallenge: strings.Repeat("a", 64), Keeper: keeper, Supervisor: supervisor, Native: native, StopSequence: 1, Binding: archivedSnapshotBinding{Selected: scope.Selected, BootID: scope.BootID, PID: supervisor.PID, StartTicks: supervisor.Start, CLISHA256: invocation.CLISHA256}, SnapshotSHA256: strings.Repeat("b", 64), SnapshotIdentity: Identity{Device: 1, Inode: 500, Mode: 0100400, Size: 1024}}

	operations := []string{"intent", "fence-intent", "fenced", "fence-intent", "fenced", "fence-intent", "fenced", "restore-intent", "restored", "restore-intent", "restored", "restore-intent", "restored", "terminal"}
	indices := []int{-1, 0, 0, 1, 1, 2, 2, 2, 2, 1, 1, 0, 0, -1}
	var current [3]image
	for i := range current {
		current[i] = scope.Images[i].Original
	}
	var receipts [][]byte
	for i, operation := range operations {
		request := archivedRequest{Schema: "syswarden-apk-removal-preparation-request/v1", Operation: operation, Challenge: fmt.Sprintf("%064x", i+1), Index: indices[i]}
		if i == 0 {
			request.Scope = bytes.TrimSuffix(scopeRaw, []byte{'\n'})
			request.Invocation = &invocation
		} else if i < 13 {
			n := indices[i]
			if operation == "fenced" {
				current[n].Identity.Mode = 0100640
				current[n].Identity.ChangedSec++
			}
			if operation == "restored" {
				current[n].Identity.Mode = 0100750
				current[n].Identity.ChangedSec++
			}
			copy := current[n]
			request.Image = &copy
		}
		receipt := archivedReceipt{Schema: "syswarden-apk-removal-preparation-receipt/v1", Transaction: tx, ScopeSHA256: scopeSHA, Original: original, Request: request, TerminalRestoration: i == 13}
		receipts = append(receipts, mustJSON(t, receipt))
	}
	intent := Intent{Transaction: tx, ScopeSHA256: scopeSHA}
	head := rechain(t, &intent, receipts)
	return intent, head, receipts
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := CanonicalBytes(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rechain(t *testing.T, intent *Intent, receipts [][]byte) []byte {
	t.Helper()
	previous := ""
	var head []byte
	for i, raw := range receipts {
		var receipt archivedReceipt
		if err := json.Unmarshal(raw, &receipt); err != nil {
			t.Fatal(err)
		}
		receipt.Sequence = uint64(i + 1)
		receipt.PreviousSHA256 = previous
		receipt.Request.Sequence = receipt.Sequence
		receipt.Request.PreviousSHA256 = previous
		receipts[i] = mustJSON(t, receipt)
		sum := Digest(receipts[i])
		head = append(head, mustJSON(t, archivedHead{Schema: "syswarden-apk-removal-preparation-head/v1", Transaction: intent.Transaction, Sequence: uint64(i + 1), PreviousSHA256: previous, ReceiptSHA256: sum})...)
		previous = sum
	}
	intent.HeadSHA256 = Digest(head)
	intent.TerminalReceiptSHA256 = previous
	return head
}

func writeFixture(t *testing.T, path string, raw []byte) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := parent.WriteFile(filepath.Base(path), raw, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
}
func directoryFixture(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0700); err != nil { // #nosec G302 -- Fixtures require an owner-searchable private directory.
		t.Fatal(err)
	}
}
func identityPath(t *testing.T, path string) Identity {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return physical(info.Sys().(*syscall.Stat_t))
}

func inspectionFixture(t *testing.T) (string, string) {
	t.Helper()
	host := t.TempDir()
	catalogPath := filepath.Join(host, CatalogRoot)
	entry := filepath.Join(catalogPath, EntryName(1))
	archive := filepath.Join(entry, "archive")
	directoryFixture(t, archive)
	intent, head, receipts := fixtureChain(t)
	transaction := filepath.Join(archive, intent.Transaction)
	directoryFixture(t, transaction)
	writeFixture(t, filepath.Join(archive, "head.log"), head)
	for i, raw := range receipts {
		writeFixture(t, filepath.Join(transaction, fmt.Sprintf("receipt-%06d.json", i+1)), raw)
	}
	intent.Schema = IntentSchema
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
	commit := Commit{Schema: CommitSchema, Entry: 1, IntentSHA256: Digest(intentRaw), ArchiveRoot: identityPath(t, archive), Outcome: "exact-restoration-archived", TerminalReceiptSHA256: intent.TerminalReceiptSHA256}
	commitRaw := mustJSON(t, commit)
	writeFixture(t, filepath.Join(entry, "commit.json"), commitRaw)
	first := mustJSON(t, Head{Schema: HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: Digest(intentRaw)})
	second := mustJSON(t, Head{Schema: HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: Digest(first), RecordSHA256: Digest(commitRaw)})
	writeFixture(t, filepath.Join(catalogPath, "head.log"), append(first, second...))
	return host, catalogPath
}

func fixtureOwnerID(value int) uint32 {
	if value < 0 || value > 1<<32-1 {
		panic("fixture process identifier is outside the Linux ownership range")
	}
	return uint32(value)
}

func inspectFixture(host string) error {
	return check(context.Background(), host, fixtureOwnerID(os.Geteuid()), fixtureOwnerID(os.Getegid()))
}

func TestRetirementInspectionCompleteDataOnlyCatalog(t *testing.T) {
	host, _ := inspectionFixture(t)
	if err := inspectFixture(host); err != nil {
		t.Fatal("Read-only complete catalog inspection failed", err)
	}
}

func TestRetirementInspectionRefusesIncompleteOrChangedState(t *testing.T) {
	for _, name := range []string{"missing-intent", "pending-without-commit", "pending-head", "truncated-head", "missing-archive", "changed-archive-inode", "changed-receipt", "replaced-same-bytes", "extra-entry", "extra-archive-member", "archive-symlink", "empty-catalog", "active-source-replacement"} {
		t.Run(name, func(t *testing.T) {
			host, catalog := inspectionFixture(t)
			entry := filepath.Join(catalog, EntryName(1))
			archive := filepath.Join(entry, "archive")
			tx := "attempt-" + strings.Repeat("a", 64)
			receipt := filepath.Join(archive, tx, "receipt-000001.json")
			switch name {
			case "missing-intent":
				if err := os.Remove(filepath.Join(entry, "intent.json")); err != nil {
					t.Fatal(err)
				}
			case "pending-without-commit":
				if err := os.Remove(filepath.Join(entry, "commit.json")); err != nil {
					t.Fatal(err)
				}
			case "pending-head":
				raw := fixtureBytes(t, host, filepath.Join(catalog, "head.log"))
				writeFixture(t, filepath.Join(catalog, "head.log"), append(bytes.Split(raw, []byte{'\n'})[0], '\n'))
			case "truncated-head":
				raw := fixtureBytes(t, host, filepath.Join(catalog, "head.log"))
				writeFixture(t, filepath.Join(catalog, "head.log"), raw[:len(raw)-1])
			case "missing-archive":
				if err := os.Rename(archive, filepath.Join(entry, "preserved-archive")); err != nil {
					t.Fatal(err)
				}
			case "changed-archive-inode":
				if err := os.Rename(archive, filepath.Join(entry, "preserved-archive")); err != nil {
					t.Fatal(err)
				}
				directoryFixture(t, archive)
			case "changed-receipt":
				writeFixture(t, receipt, []byte("changed\n"))
			case "replaced-same-bytes":
				raw := fixtureBytes(t, host, receipt)
				if err := os.Rename(receipt, receipt+".preserved"); err != nil {
					t.Fatal(err)
				}
				writeFixture(t, receipt, raw)
			case "extra-entry":
				directoryFixture(t, filepath.Join(catalog, EntryName(2)))
			case "extra-archive-member":
				writeFixture(t, filepath.Join(archive, "unrecorded"), []byte("retained\n"))
			case "archive-symlink":
				if err := os.Rename(archive, filepath.Join(entry, "preserved-archive")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("preserved-archive", archive); err != nil {
					t.Fatal(err)
				}
			case "empty-catalog":
				if err := os.Rename(catalog, catalog+"-preserved"); err != nil {
					t.Fatal(err)
				}
				directoryFixture(t, catalog)
			case "active-source-replacement":
				writeFixture(t, filepath.Join(host, ActiveRoot), []byte("administrator replacement, preserve exactly\n"))
			}
			if err := inspectFixture(host); err == nil {
				t.Fatal("Incomplete or changed retirement was accepted")
			}
			if name == "active-source-replacement" {
				raw := fixtureBytes(t, host, filepath.Join(host, ActiveRoot))
				if string(raw) != "administrator replacement, preserve exactly\n" {
					t.Fatal("Inspection changed a replacement")
				}
			}
		})
	}
}

func TestRetirementInspectionOriginalCatalogLock(t *testing.T) {
	host, _ := inspectionFixture(t)
	file, err := os.OpenInRoot(host, strings.TrimPrefix(CatalogRoot, "/"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := inspectFixture(host); err == nil {
		t.Fatal("Inspection ignored original exclusive catalog ownership")
	}
}

func TestRetirementInspectionSameBytesCannotReplaceOriginalInode(t *testing.T) {
	host, catalog := inspectionFixture(t)
	entry := filepath.Join(catalog, EntryName(1))
	archive := filepath.Join(entry, "archive")
	tx := "attempt-" + strings.Repeat("a", 64)
	path := filepath.Join(archive, tx, "receipt-000001.json")
	raw := fixtureBytes(t, host, path)
	if err := os.Rename(path, filepath.Join(host, "preserved-original-receipt")); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, raw)
	// Rebind every changed directory and outer checksum so the remaining
	// mismatch is the original receipt inode, despite byte-for-byte equality.
	var intent Intent
	intentRaw := fixtureBytes(t, host, filepath.Join(entry, "intent.json"))
	if err := json.Unmarshal(intentRaw, &intent); err != nil {
		t.Fatal(err)
	}
	for i := range intent.Objects {
		if intent.Objects[i].Path == tx {
			intent.Objects[i].Identity = identityPath(t, filepath.Join(archive, tx))
		}
	}
	intentRaw = mustJSON(t, intent)
	writeFixture(t, filepath.Join(entry, "intent.json"), intentRaw)
	var commit Commit
	commitRaw := fixtureBytes(t, host, filepath.Join(entry, "commit.json"))
	if err := json.Unmarshal(commitRaw, &commit); err != nil {
		t.Fatal(err)
	}
	commit.IntentSHA256 = Digest(intentRaw)
	commitRaw = mustJSON(t, commit)
	writeFixture(t, filepath.Join(entry, "commit.json"), commitRaw)
	first := mustJSON(t, Head{Schema: HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: Digest(intentRaw)})
	second := mustJSON(t, Head{Schema: HeadSchema, Sequence: 2, Entry: 1, Operation: "commit", PreviousSHA256: Digest(first), RecordSHA256: Digest(commitRaw)})
	writeFixture(t, filepath.Join(catalog, "head.log"), append(first, second...))
	if err := inspectFixture(host); err == nil || !strings.Contains(err.Error(), "immutable object differs from original identity or bytes") {
		t.Fatal("Same bytes acquired the original receipt inode binding", err)
	}
	if kept := fixtureBytes(t, host, filepath.Join(host, "preserved-original-receipt")); !bytes.Equal(kept, raw) {
		t.Fatal("Inspection changed the preserved original receipt")
	}
}

func TestRetirementInspectionContextAndAbsence(t *testing.T) {
	host := t.TempDir()
	if err := inspectFixture(host); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if Check(ctx, host) == nil || Check(nil, host) == nil || Check(context.Background(), "relative") == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
		t.Fatal("Invalid inspection context was accepted")
	}
	directoryFixture(t, filepath.Join(host, ActiveRoot))
	if inspectFixture(host) == nil {
		t.Fatal("Empty active store was treated as restored")
	}
}

func TestRetirementArchivePhaseContractIsDataOnly(t *testing.T) {
	for _, name := range []string{"manager-event", "old-purpose", "wrong-mode", "changed-image", "repeated-challenge", "early-terminal", "missing-image", "reordered-restore", "different-snapshot", "duplicate-json-key"} {
		t.Run(name, func(t *testing.T) {
			intent, _, receipts := fixtureChain(t)
			var row archivedReceipt
			if err := json.Unmarshal(receipts[2], &row); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "manager-event":
				row.Request.Manager = json.RawMessage(`{"fixture":"not-authority"}`)
			case "wrong-mode":
				row.Request.Image.Identity.Mode = 0100755
			case "changed-image":
				row.Request.Image.Identity.Inode++
			case "repeated-challenge":
				row.Request.Challenge = fmt.Sprintf("%064x", 1)
			case "early-terminal":
				row.TerminalRestoration = true
			case "missing-image":
				row.Request.Image = nil
			case "reordered-restore":
				row.Request.Operation = "restore-intent"
			case "different-snapshot":
				row.Original.Binding.PID++
			case "old-purpose":
				var first archivedReceipt
				if err := json.Unmarshal(receipts[0], &first); err != nil {
					t.Fatal(err)
				}
				var scope archivedScope
				if err := json.Unmarshal(first.Request.Scope, &scope); err != nil {
					t.Fatal(err)
				}
				scope.Purpose = "temporary-execution-fence-and-exact-restoration"
				raw := mustJSON(t, scope)
				first.Request.Scope = bytes.TrimSuffix(raw, []byte{'\n'})
				intent.ScopeSHA256 = Digest(raw)
				for i := range receipts {
					var item archivedReceipt
					if err := json.Unmarshal(receipts[i], &item); err != nil {
						t.Fatal(err)
					}
					item.ScopeSHA256 = intent.ScopeSHA256
					if i == 0 {
						item.Request.Scope = first.Request.Scope
					}
					receipts[i] = mustJSON(t, item)
				}
				row.ScopeSHA256 = intent.ScopeSHA256
			}
			receipts[2] = mustJSON(t, row)
			head := rechain(t, &intent, receipts)
			if name == "duplicate-json-key" {
				receipts[2] = bytes.Replace(receipts[2], []byte(`"schema":`), []byte(`"schema":"duplicate","schema":`), 1)
			}
			if err := validateArchiveChain(intent, head, receipts); err == nil {
				t.Fatal("Malformed archived phase data was accepted")
			}
		})
	}
}

// Rehash raw hostile evidence without decoding it into the admitted types.
// Consequently a null/boolean object reaches the actual strict reader with
// correct outer hashes instead of failing merely because its hash was stale.
func rechainRaw(t *testing.T, intent *Intent, receipts [][]byte) []byte {
	t.Helper()
	previous := ""
	var head []byte
	for i, raw := range receipts {
		var envelope struct {
			Previous string `json:"previous_sha256"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatal(err)
		}
		old, _ := json.Marshal(envelope.Previous)
		replacement, _ := json.Marshal(previous)
		raw = bytes.ReplaceAll(raw, append([]byte(`"previous_sha256":`), old...), append([]byte(`"previous_sha256":`), replacement...))
		receipts[i] = raw
		sum := Digest(raw)
		head = append(head, mustJSON(t, archivedHead{Schema: "syswarden-apk-removal-preparation-head/v1", Transaction: intent.Transaction, Sequence: uint64(i + 1), PreviousSHA256: previous, ReceiptSHA256: sum})...)
		previous = sum
	}
	intent.HeadSHA256 = Digest(head)
	intent.TerminalReceiptSHA256 = previous
	return head
}

func replaceRawField(t *testing.T, raw []byte, name string, replacement []byte) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	before, ok := fields[name]
	if !ok {
		t.Fatal("Missing hostile fixture field", name)
	}
	key := []byte(`"` + name + `":`)
	old := append(append([]byte(nil), key...), before...)
	after := append(append([]byte(nil), key...), replacement...)
	if bytes.Count(raw, old) != 1 {
		t.Fatal("Hostile fixture replacement is not exact", name)
	}
	return bytes.Replace(raw, old, after, 1)
}

func TestRetirementArchiveRejectsRehashedSemanticSubstitution(t *testing.T) {
	for _, name := range []string{"null-invocation", "empty-invocation", "boolean-original", "empty-original", "wrong-approval", "zero-deadline", "detached-snapshot", "wrong-creator-chain", "missing-services", "present-service", "missing-membership", "runtime-substitution", "world-substitution", "selected-substitution", "boot-substitution"} {
		t.Run(name, func(t *testing.T) {
			intent, _, receipts := fixtureChain(t)
			var first archivedReceipt
			if err := json.Unmarshal(receipts[0], &first); err != nil {
				t.Fatal(err)
			}
			var scope archivedScope
			if err := json.Unmarshal(first.Request.Scope, &scope); err != nil {
				t.Fatal(err)
			}
			scopeChanged := false
			switch name {
			case "wrong-approval":
				first.Request.Invocation.Approval = strings.Repeat("f", 64)
			case "zero-deadline":
				first.Request.Invocation.DeadlineBootNano = 0
			case "detached-snapshot":
				first.Original.Binding.PID++
			case "wrong-creator-chain":
				first.Original.Keeper.ParentPID++
			case "missing-services":
				scope.Services.Inputs = nil
				scopeChanged = true
			case "present-service":
				scope.Services.Inputs[0].Kind = "file"
				scopeChanged = true
			case "missing-membership":
				for i, row := range scope.Services.Inputs {
					if row.Kind == "membership" {
						scope.Services.Inputs = append(scope.Services.Inputs[:i], scope.Services.Inputs[i+1:]...)
						break
					}
				}
				scopeChanged = true
			case "runtime-substitution":
				scope.Runtime[0].File.SHA256 = strings.Repeat("f", 64)
				scopeChanged = true
			case "world-substitution":
				scope.World.Path = "etc/apk/another-world"
				scopeChanged = true
			case "selected-substitution":
				scope.Selected.PackageName = "syswarden"
				scopeChanged = true
			case "boot-substitution":
				scope.BootID = "00000002-0002-0002-0002-000000000002"
				scopeChanged = true
			}
			if scopeChanged {
				scopeRaw := mustJSON(t, scope)
				first.Request.Scope = bytes.TrimSuffix(scopeRaw, []byte{'\n'})
				intent.ScopeSHA256 = Digest(scopeRaw)
				first.Request.Invocation.Approval = intent.ScopeSHA256
			}
			for i := range receipts {
				var row archivedReceipt
				if err := json.Unmarshal(receipts[i], &row); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					row = first
				}
				row.ScopeSHA256 = intent.ScopeSHA256
				if name == "detached-snapshot" || name == "wrong-creator-chain" {
					row.Original = first.Original
				}
				receipts[i] = mustJSON(t, row)
			}
			if name == "boolean-original" || name == "empty-original" {
				replacement := []byte("true")
				if name == "empty-original" {
					replacement = []byte("{}")
				}
				for i := range receipts {
					receipts[i] = replaceRawField(t, receipts[i], "original_snapshot", replacement)
				}
			}
			if name == "null-invocation" || name == "empty-invocation" {
				replacement := []byte("null")
				if name == "empty-invocation" {
					replacement = []byte("{}")
				}
				var row map[string]json.RawMessage
				if err := json.Unmarshal(receipts[0], &row); err != nil {
					t.Fatal(err)
				}
				request := replaceRawField(t, row["request"], "invocation", replacement)
				receipts[0] = replaceRawField(t, receipts[0], "request", request)
			}
			head := rechainRaw(t, &intent, receipts)
			if err := validateArchiveChain(intent, head, receipts); err == nil {
				t.Fatal("Correctly rehashed malformed terminal evidence was accepted")
			}
		})
	}
}
