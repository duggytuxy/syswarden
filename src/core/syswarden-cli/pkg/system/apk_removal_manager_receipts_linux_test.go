//go:build linux && amd64

package system

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// These synthetic engine/host fixtures exercise actual local files and flocks.
// They are receipt-store regressions, not genuine installed OpenRC acceptance.
func apkManagerReceiptFixture(t *testing.T) (string, string, *apkRemovalManagerCustody) {
	t.Helper()
	host, record, dormant, original := apkManagerCustodyFixture(t)
	raw, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(t.TempDir(), "attempt")
	owner, err := acquireAPKRemovalManagerCustodyRetained(t.Context(), host, record, dormant, original, store, raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	return host, store, owner
}

func apkManagerReceiptCopyPrefix(t *testing.T, source string, binding apkRemovalManagerReceiptBinding, count int) (string, apkRemovalManagerReceiptBinding) {
	t.Helper()
	destination := filepath.Join(t.TempDir(), "attempt")
	if err := os.Mkdir(destination, 0700); err != nil {
		t.Fatal(err)
	}
	binding.Leaves = slices.Clone(binding.Leaves[:count])
	for _, leaf := range binding.Leaves {
		raw, err := readSystemTestFileAt(source, leaf.Name)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeSystemTestFileAt(destination, leaf.Name, raw, 0400); err != nil {
			t.Fatal(err)
		}
	}
	return destination, binding
}

func TestAPKRemovalManagerReceiptsRetainExactDebtAcrossReopen(t *testing.T) {
	host, store, owner := apkManagerReceiptFixture(t)
	if len(owner.ReceiptBinding().Leaves) != 6 {
		t.Fatal("acquisition did not retain both complete inode phases")
	}
	copy := owner.ReceiptBinding()
	copy.Leaves[0].Name = "forged"
	if owner.ReceiptBinding().Leaves[0].Name != "candidate.json" {
		t.Fatal("binding escaped by mutable reference")
	}
	if _, err := openAPKRemovalManagerReceipts(t.Context(), store, host, owner.ReceiptBinding()); err == nil {
		t.Fatal("fresh reader bypassed retained writer flock")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	binding := owner.ReceiptBinding()
	if len(binding.Leaves) != 7 || binding.Leaves[6].Name != "released-retained.json" {
		t.Fatal("descriptor release was not retained")
	}
	for _, schema := range []string{apkRemovalKeeperJournalSchema, apkRemovalKeeperPayloadJournalSchema, apkRemovalKeeperHostJournalSchema, apkRemovalKeeperReleaseJournalSchema, apkRemovalKeeperDormantJournalSchema} {
		legacy := binding
		legacy.Schema = schema
		if _, err := openAPKRemovalManagerReceipts(t.Context(), store, host, legacy); err == nil {
			t.Fatal("legacy keeper schema acquired new receipt authority", schema)
		}
	}
	reopened, err := openAPKRemovalManagerReceipts(t.Context(), store, host, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if !reopened.released || reopened.writer || len(reopened.created) != 2 || len(reopened.acquired) != 2 {
		t.Fatal("reopen reconstructed unsupported authority or lost debt")
	}
	candidate, err := readSystemTestFileAt(store, "candidate.json")
	if err != nil {
		t.Fatal(err)
	}
	missingDigest := reopened.intent
	missingDigest.Original = slices.Clone(missingDigest.Original)
	missingDigest.Original[0].ContentSHA256 = ""
	if err := validateAPKRemovalManagerIntent(missingDigest, candidate); err == nil {
		t.Fatal("original absence lost its mandatory empty-content digest")
	}
	if err := reopened.append(t.Context(), "forged.json", []byte("{}\n")); err == nil {
		t.Fatal("reopened evidence accepted a new live receipt")
	}
	for _, mutex := range owner.Record().Mutexes {
		info, err := os.Lstat(filepath.Join(host, mutex.Path))
		if err != nil || apkRemovalHostIdentity(info) != mutex.Held {
			t.Fatal("release changed retained cleanup debt", err)
		}
		file, err := openSystemTestFileAt(host, mutex.Path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal("owner descriptor was not actually released", err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !owner.Record().CleanupRequired || owner.Record().RestoredOriginalAbsence {
		t.Fatal("release claimed terminal cleanup")
	}
}

func TestAPKRemovalManagerReceiptsInterruptedPrefixesRemainEvidenceOnly(t *testing.T) {
	for _, phase := range []struct {
		name           string
		count, created int
	}{
		{"intent", 2, 0}, {"first-created", 3, 1}, {"first-acquired", 4, 1}, {"second-created", 5, 2}, {"second-acquired", 6, 2},
	} {
		t.Run(phase.name, func(t *testing.T) {
			host, store, owner := apkManagerReceiptFixture(t)
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			prefix, binding := apkManagerReceiptCopyPrefix(t, store, owner.ReceiptBinding(), phase.count)
			for _, entry := range owner.Record().Mutexes[phase.created:] {
				if err := os.Remove(filepath.Join(host, entry.Path)); err != nil {
					t.Fatal(err)
				}
			}
			reader, err := openAPKRemovalManagerReceipts(t.Context(), prefix, host, binding)
			if err != nil {
				t.Fatal(err)
			}
			if reader.writer || reader.released || len(reader.created) != phase.created {
				t.Fatal("incomplete prefix gained live or complete authority")
			}
			if err := reader.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAPKRemovalManagerReceiptsRefuseUnaccountedInterruption(t *testing.T) {
	for _, change := range []string{"unreceipted-inode", "pending-leaf", "missing-leaf", "skipped-phase", "unknown-member", "wrong-hash", "wrong-schema", "duplicate-leaf"} {
		t.Run(change, func(t *testing.T) {
			host, store, owner := apkManagerReceiptFixture(t)
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			binding := owner.ReceiptBinding()
			if change == "unreceipted-inode" {
				store, binding = apkManagerReceiptCopyPrefix(t, store, binding, 2)
			} else {
				switch change {
				case "pending-leaf":
					if err := os.WriteFile(filepath.Join(store, ".syswarden-core.created.json.pending"), []byte("partial"), 0600); err != nil {
						t.Fatal(err)
					}
				case "missing-leaf":
					if err := os.Remove(filepath.Join(store, binding.Leaves[2].Name)); err != nil {
						t.Fatal(err)
					}
				case "skipped-phase":
					if err := os.Remove(filepath.Join(store, binding.Leaves[2].Name)); err != nil {
						t.Fatal(err)
					}
					binding.Leaves = append(binding.Leaves[:2], binding.Leaves[3:]...)
				case "unknown-member":
					if err := os.WriteFile(filepath.Join(store, "foreign"), []byte("administrator"), 0400); err != nil {
						t.Fatal(err)
					}
				case "wrong-hash":
					binding.Leaves[2].SHA256 = apkTransitionDigest([]byte("different"))
				case "wrong-schema":
					binding.Schema = apkRemovalKeeperDormantJournalSchema
				case "duplicate-leaf":
					binding.Leaves[3] = binding.Leaves[2]
				}
			}
			if _, err := openAPKRemovalManagerReceipts(t.Context(), store, host, binding); err == nil {
				t.Fatal("interrupted or changed evidence was accepted")
			}
			for _, entry := range owner.Record().Mutexes {
				if _, err := os.Lstat(filepath.Join(host, entry.Path)); err != nil {
					t.Fatal("refusal removed retained name", err)
				}
			}
		})
	}
}

func TestAPKRemovalManagerReceiptsPreserveAdministratorChanges(t *testing.T) {
	for _, change := range []string{"replacement", "content", "mode", "hardlink", "symlink", "missing", "parent"} {
		t.Run(change, func(t *testing.T) {
			host, store, owner := apkManagerReceiptFixture(t)
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			binding := owner.ReceiptBinding()
			entry := owner.Record().Mutexes[0]
			name := filepath.Join(host, entry.Path)
			switch change {
			case "replacement":
				if err := os.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "content":
				if err := os.WriteFile(name, []byte("administrator"), 0600); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := chmodSystemTestPathAt(host, entry.Path, 0640); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(name, name+".administrator"); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(name)+".original", name); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			case "parent":
				parent := filepath.Dir(name)
				if err := os.Rename(parent, parent+".original"); err != nil {
					t.Fatal(err)
				}
				if err := mkdirSystemTestAt(host, systemFixtureRelative(t, host, parent), 0755); err != nil {
					t.Fatal(err)
				}
			}
			before, beforeErr := os.Lstat(name)
			if _, err := openAPKRemovalManagerReceipts(t.Context(), store, host, binding); err == nil {
				t.Fatal("changed manager inode was accepted")
			}
			after, afterErr := os.Lstat(name)
			if (beforeErr == nil) != (afterErr == nil) || beforeErr != nil && (!errors.Is(beforeErr, os.ErrNotExist) || !errors.Is(afterErr, os.ErrNotExist)) || beforeErr == nil && apkRemovalHostIdentity(before) != apkRemovalHostIdentity(after) {
				t.Fatal("refusal changed administrator state")
			}
		})
	}
}

func TestAPKRemovalManagerReceiptsNeverOverwriteOrClaimForeignRelease(t *testing.T) {
	host, store, owner := apkManagerReceiptFixture(t)
	before := owner.ReceiptBinding()
	entry := owner.Record().Mutexes[0]
	name := filepath.Join(host, entry.Path)
	if err := os.Rename(name, name+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("administrator"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err == nil {
		t.Fatal("foreign replacement obtained successful release receipt")
	}
	if !reflect.DeepEqual(before, owner.ReceiptBinding()) {
		t.Fatal("refusal fabricated a release receipt")
	}
	raw, err := readSystemTestFileAt(host, entry.Path)
	if err != nil || !bytes.Equal(raw, []byte("administrator")) {
		t.Fatal("close altered administrator replacement", err)
	}
	if _, err := os.Lstat(filepath.Join(store, "released-retained.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed release created a terminal receipt", err)
	}
	// A preexisting attempt is never reused, even if its evidence is incomplete.
	otherHost, record, dormant, original := apkManagerCustodyFixture(t)
	candidate, err := apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	other, err := acquireAPKRemovalManagerCustodyRetained(t.Context(), otherHost, record, dormant, original, store, candidate)
	if err == nil {
		t.Fatal("existing receipt attempt was overwritten")
	}
	if other != nil {
		_ = other.Close()
	}
	for _, original := range dormant.Inputs {
		if original.Kind == "absent" && (original.Path == openRCWireGuardMutexDirectory+"/syswarden-core" || original.Path == openRCWireGuardMutexDirectory+"/syswarden-firewall") {
			if _, err := os.Lstat(filepath.Join(otherHost, original.Path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("name created before durable new intent", err)
			}
		}
	}
}

func TestAPKRemovalManagerReceiptsRefuseLiveLeafReplacement(t *testing.T) {
	_, store, owner := apkManagerReceiptFixture(t)
	name := filepath.Join(store, "intent.json")
	raw, err := readSystemTestFileAt(store, "intent.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name, name+".original"); err != nil {
		t.Fatal(err)
	}
	if err := writeSystemTestFileAt(store, "intent.json", raw, 0400); err != nil {
		t.Fatal(err)
	}
	if err := owner.Revalidate(t.Context()); err == nil {
		t.Fatal("same-byte live receipt inode replacement was accepted")
	}
	if err := owner.Close(); err == nil {
		t.Fatal("changed receipt inventory produced successful release")
	}
}
