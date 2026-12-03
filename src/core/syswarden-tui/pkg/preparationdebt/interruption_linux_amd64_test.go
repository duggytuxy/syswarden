//go:build linux && amd64

package preparationdebt

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type interruptionFixture struct {
	host, catalog, entry, archive, active string
	intentRaw, commitRaw, first, second   []byte
}

func fixtureBytes(t *testing.T, host, path string) []byte {
	t.Helper()
	relative, err := filepath.Rel(host, path)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(host)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	b, err := root.ReadFile(relative)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newInterruptionFixture(t *testing.T) interruptionFixture {
	t.Helper()
	intent, head, receipts := firstHookRepositoriesFixture(t, nil)
	host, catalog := writeFirstHookInspectionFixture(t, intent, EmptyRepositoriesCommitSchema, head, receipts)
	entry := filepath.Join(catalog, EntryName(1))
	rows := bytes.SplitAfter(fixtureBytes(t, host, filepath.Join(catalog, "head.log")), []byte{'\n'})
	return interruptionFixture{
		host: host, catalog: catalog, entry: entry, archive: filepath.Join(entry, "archive"), active: filepath.Join(host, ActiveRoot),
		intentRaw: fixtureBytes(t, host, filepath.Join(entry, "intent.json")), commitRaw: fixtureBytes(t, host, filepath.Join(entry, "commit.json")),
		first: rows[0], second: rows[1],
	}
}

func (f interruptionFixture) inspect(t *testing.T, selected []byte, held *os.File) (*InterruptionReview, error) {
	t.Helper()
	return inspectInterruption(t.Context(), f.host, Digest(selected), held, fixtureOwnerID(os.Geteuid()), fixtureOwnerID(os.Getegid()))
}

func TestInterruptionAuthenticatesOnlyExactRetirementCuts(t *testing.T) {
	for _, stage := range []string{InterruptionIntentActive, InterruptionIntentArchived, InterruptionCommitRecordOnly, InterruptionCommitLinked} {
		t.Run(stage, func(t *testing.T) {
			f := newInterruptionFixture(t)
			if stage == InterruptionIntentActive {
				if err := os.Rename(f.archive, f.active); err != nil {
					t.Fatal(err)
				}
				var intent Intent
				if err := json.Unmarshal(f.intentRaw, &intent); err != nil {
					t.Fatal(err)
				}
				intent.SourceRoot = identityPath(t, f.active)
				f.intentRaw = mustJSON(t, intent)
				f.first = mustJSON(t, Head{Schema: HeadSchema, Sequence: 1, Entry: 1, Operation: "intent", RecordSHA256: Digest(f.intentRaw)})
				writeFixture(t, filepath.Join(f.entry, "intent.json"), f.intentRaw)
			}
			selected := f.commitRaw
			if stage == InterruptionIntentActive || stage == InterruptionIntentArchived {
				if err := os.Remove(filepath.Join(f.entry, "commit.json")); err != nil {
					t.Fatal(err)
				}
				selected = f.intentRaw
			}
			headPath := filepath.Join(f.catalog, "head.log")
			if stage != InterruptionCommitLinked {
				writeFixture(t, headPath, f.first)
			}
			before, head := identityPath(t, headPath), fixtureBytes(t, f.host, headPath)
			v, err := f.inspect(t, selected, nil)
			if err != nil {
				t.Fatal(err)
			}
			if v.Stage != stage || v.ActivePresent != (stage == InterruptionIntentActive) || v.GatePresent || v.ProtocolPresent || v.IntentSHA256 != Digest(f.intentRaw) || v.HeadIdentity != before || !bytes.Equal(v.HeadRaw, head) {
				t.Fatal("Interruption readback changed the selected stage or head")
			}
			if v.CatalogIdentity != identityPath(t, f.catalog) || (v.CommitSHA256 != "") != bytes.Equal(selected, f.commitRaw) || v.CommitSHA256 != "" && v.CommitSHA256 != Digest(f.commitRaw) {
				t.Fatal("Interruption readback lost catalog or commit identity")
			}
			if stage == InterruptionCommitRecordOnly && !bytes.Equal(v.NextHeadRaw, f.second) || stage != InterruptionCommitRecordOnly && len(v.NextHeadRaw) != 0 {
				t.Fatal("Expected append bytes differ from the original writer or stage")
			}
			if v.OriginalBootID == "" || v.Transaction == "" || v.ScopeSHA256 == "" || v.Gate.Path != firstHookGate || v.Gate.Identity.Inode == 0 || len(v.Gate.Content) == 0 || v.Lock.Inode == 0 || len(v.LockParents) != 4 || len(v.GateParents) != 4 || v.GateParents[3].Path != "etc/apk/commit_hooks.d" || v.World.Path != "etc/apk/world" || v.Database.Path != "lib/apk/db/installed" {
				t.Fatal("Validated live comparison inputs are incomplete")
			}
			source := f.archive
			if v.ActivePresent {
				source = f.active
			}
			if len(v.Images) != 3 || v.ArchiveIdentity != identityPath(t, source) {
				t.Fatal("Interruption readback lost the source journal")
			}
			for i, name := range []string{"receipt-000015.json", "receipt-000013.json", "receipt-000011.json"} {
				var row firstHookReceipt
				if err := json.Unmarshal(fixtureBytes(t, f.host, filepath.Join(source, v.Transaction, name)), &row); err != nil {
					t.Fatal(err)
				}
				if row.Request.Index != i || v.Images[i].Identity != row.Request.Image.Identity || v.Images[i].SHA256 != row.Request.Image.SHA256 {
					t.Fatal("Recovery comparison did not use the final restored image")
				}
			}
			if (inspectFixture(f.host) == nil) != (stage == InterruptionCommitLinked) {
				t.Fatal("Interruption review changed ordinary startup admission")
			}
			if identityPath(t, headPath) != before || !bytes.Equal(fixtureBytes(t, f.host, headPath), head) {
				t.Fatal("Inspection modified the original head")
			}
		})
	}
}

func TestInterruptionRefusesUnboundOrAmbiguousEvidence(t *testing.T) {
	for _, fault := range []string{"wrong-selector", "intent-instead-of-commit", "partial-intent", "partial-commit", "extra-row", "wrong-commit-head", "commit-tamper", "receipt-tamper", "archive-substitution", "second-source", "extra-entry", "missing-intent", "historical-catalog"} {
		t.Run(fault, func(t *testing.T) {
			f := newInterruptionFixture(t)
			head := filepath.Join(f.catalog, "head.log")
			selected := f.commitRaw
			switch fault {
			case "wrong-selector":
				selected = []byte("different approval")
			case "intent-instead-of-commit":
				selected = f.intentRaw
				writeFixture(t, head, f.first)
			case "partial-intent":
				writeFixture(t, head, f.first[:len(f.first)-1])
			case "partial-commit":
				writeFixture(t, head, append(bytes.Clone(f.first), f.second[:len(f.second)-1]...))
			case "extra-row":
				writeFixture(t, head, append(fixtureBytes(t, f.host, head), f.second...))
			case "wrong-commit-head":
				writeFixture(t, head, append(bytes.Clone(f.first), f.first...))
			case "commit-tamper":
				writeFixture(t, head, f.first)
				selected = bytes.Replace(f.commitRaw, []byte(`"package_erase":false`), []byte(`"package_erase":true`), 1)
				writeFixture(t, filepath.Join(f.entry, "commit.json"), selected)
			case "receipt-tamper":
				var intent Intent
				if err := json.Unmarshal(f.intentRaw, &intent); err != nil {
					t.Fatal(err)
				}
				writeFixture(t, filepath.Join(f.archive, intent.Transaction, "receipt-000009.json"), []byte("{}\n"))
			case "archive-substitution":
				if err := os.Rename(f.archive, filepath.Join(f.host, "retained-original")); err != nil {
					t.Fatal(err)
				}
				directoryFixture(t, f.archive)
			case "second-source":
				directoryFixture(t, f.active)
			case "extra-entry":
				directoryFixture(t, filepath.Join(f.catalog, EntryName(2)))
			case "missing-intent":
				if err := os.Remove(filepath.Join(f.entry, "intent.json")); err != nil {
					t.Fatal(err)
				}
			case "historical-catalog":
				f.host, f.catalog = firstHookInspectionFixture(t)
				selected = fixtureBytes(t, f.host, filepath.Join(f.catalog, EntryName(1), "commit.json"))
			}
			if review, err := f.inspect(t, selected, nil); err == nil || review != nil {
				t.Fatal("Ambiguous evidence returned a recovery review")
			}
		})
	}
}

func TestInterruptionBorrowsCatalogAndReportsResidueWithoutFollowingLinks(t *testing.T) {
	f := newInterruptionFixture(t)
	gate := filepath.Join(f.host, firstHookGate)
	directoryFixture(t, filepath.Dir(gate))
	if err := os.Symlink("foreign-dangling-target", gate); err != nil {
		t.Fatal(err)
	}
	directoryFixture(t, filepath.Join(f.host, firstHookRoot))
	original, err := os.Open(f.catalog)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	archive, err := os.Open(f.archive)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	flock := func(fd *os.File, op int) {
		t.Helper()
		if err := syscall.Flock(int(fd.Fd()), op|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
	}
	flock(archive, syscall.LOCK_EX)
	if v, err := f.inspect(t, f.commitRaw, nil); err == nil || v != nil {
		t.Fatal("Independent observer accepted a busy archive")
	}
	flock(original, syscall.LOCK_EX)
	if v, err := f.inspect(t, f.commitRaw, nil); err == nil || v != nil {
		t.Fatal("Independent observer accepted a busy catalog")
	}
	if v, err := f.inspect(t, f.commitRaw, archive); err == nil || v != nil {
		t.Fatal("Held observer accepted the wrong borrowed directory")
	}
	v, err := f.inspect(t, f.commitRaw, original)
	if err != nil || !v.GatePresent || !v.ProtocolPresent || v.ActivePresent || v.Stage != InterruptionCommitLinked || len(v.NextHeadRaw) != 0 {
		t.Fatal("Held observer failed to distinguish residue from a terminal catalog", err)
	}
	if inspectFixture(f.host) == nil {
		t.Fatal("Ordinary startup admitted retained residue")
	}
	if _, err := original.Stat(); err != nil {
		t.Fatal("Held inspection closed the caller's descriptor", err)
	}
	if _, err := InspectHeldInterruption(t.Context(), f.host, nil, strings.Repeat("a", 64)); err == nil {
		t.Fatal("Missing caller descriptor accepted")
	}
}
