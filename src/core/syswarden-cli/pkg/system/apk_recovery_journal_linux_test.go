//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func apkRecoveryJournalFixture(t *testing.T) *pinnedServiceDirectory {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	directory, err := openExistingPinnedServiceDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeAPKExecutionDirectory(directory) })
	for _, name := range []string{"candidate-helper", "execution-plan.json", "execution-approval.json", "native-gate-intent.json", "native-gate-publication.json", "original-runtime.json"} {
		mode := os.FileMode(0600)
		if name == "candidate-helper" {
			mode = 0700
		}
		if err := os.WriteFile(filepath.Join(path, name), []byte("{\"fixture\":true}\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(path, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}
func TestAPKRecoveryJournalRechecksEveryLeafAfterCompleteHashing(t *testing.T) {
	for _, change := range []string{"same-byte-replacement", "insert", "remove", "excluded-directory-replacement"} {
		t.Run(change, func(t *testing.T) {
			directory := apkRecoveryJournalFixture(t)
			if change == "excluded-directory-replacement" {
				if err := os.Mkdir(filepath.Join(directory.file.Name(), "original-runtime"), 0750); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Join(directory.file.Name(), "original-runtime"), 0750); err != nil { // #nosec G302 -- establish exact private fixture metadata independently of umask
					t.Fatal(err)
				}
			}
			journal, err := captureAPKRecoveryJournal(t.Context(), directory, false)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			fired := false
			journal.afterHash = func(name string) {
				if fired || name != "original-runtime.json" {
					return
				}
				fired = true
				path := directory.file.Name()
				switch change {
				case "same-byte-replacement":
					target := filepath.Join(path, "execution-plan.json")
					raw, err := os.ReadFile(target) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					if err != nil {
						t.Fatal(err)
					}
					other := filepath.Join(t.TempDir(), "replacement")
					if err := os.WriteFile(other, raw, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						t.Fatal(err)
					}
					if err := os.Rename(other, target); err != nil {
						t.Fatal(err)
					}
				case "insert":
					if err := os.WriteFile(filepath.Join(path, "late.json"), []byte("{}\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "remove":
					if err := os.Remove(filepath.Join(path, "execution-plan.json")); err != nil {
						t.Fatal(err)
					}
				case "excluded-directory-replacement":
					if err := os.Rename(filepath.Join(path, "original-runtime"), filepath.Join(t.TempDir(), "original")); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(filepath.Join(path, "original-runtime"), 0750); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := journal.Revalidate(t.Context()); err == nil {
				t.Fatal("late evidence drift passed final complete custody sweep")
			}
			if !fired {
				t.Fatal("replacement did not reach the later hashing interval")
			}
		})
	}
}
func TestAPKRecoveryJournalRechecksLockedParentAfterHashing(t *testing.T) {
	base := t.TempDir()
	parentPath := filepath.Join(base, "parent")
	if err := os.Mkdir(parentPath, 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := openExistingPinnedServiceDirectory(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := closeAPKExecutionDirectory(parent); err != nil {
			t.Error(err)
		}
	}()
	directory := apkRecoveryJournalFixture(t)
	executionPath := filepath.Join(parentPath, "execution")
	if err := os.Rename(directory.file.Name(), executionPath); err != nil {
		t.Fatal(err)
	}
	// Reopen under the actual named parent before capturing original custody.
	captured, err := openExistingPinnedServiceDirectory(executionPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := closeAPKExecutionDirectory(captured); err != nil {
			t.Error(err)
		}
	}()
	journal, err := captureAPKRecoveryJournal(t.Context(), captured, false)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	journal.parent = func() error { return attestRetainedDirectoryParent(parentPath, parent, false) }
	fired := false
	journal.afterHash = func(name string) {
		if fired || name != "original-runtime.json" {
			return
		}
		fired = true
		old := filepath.Join(base, "detached")
		if err := os.Rename(parentPath, old); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(parentPath, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(old, "execution"), executionPath); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.Revalidate(t.Context()); err == nil {
		t.Fatal("detached preparation lock authorized recovery")
	}
}
func TestAPKRecoveryJournalRejectsUnknownAndUnsafeExcludedEntries(t *testing.T) {
	for _, name := range []string{"native-started.json", "pre-exclusion-closed.json.pending", "source-restoration-closed.json", "native-handoff.sock", "original-runtime"} {
		t.Run(name, func(t *testing.T) {
			directory := apkRecoveryJournalFixture(t)
			if err := os.WriteFile(filepath.Join(directory.file.Name(), name), []byte("{}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			journal, err := captureAPKRecoveryJournal(t.Context(), directory, false)
			if journal != nil {
				_ = journal.Close()
			}
			if err == nil {
				t.Fatal("unknown, cross-phase or mistyped excluded entry was admitted")
			}
		})
	}
}
func TestAPKRecoveryJournalAdmitsOnlyExactAuthoredPhaseBytes(t *testing.T) {
	directory := apkRecoveryJournalFixture(t)
	journal, err := captureAPKRecoveryJournal(t.Context(), directory, false)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	raw := []byte("{\"approved\":true}\n")
	if err := writeAPKTransitionBytes(directory, "pre-exclusion-approval.json", raw); err != nil {
		t.Fatal(err)
	}
	if err := journal.Revalidate(t.Context()); err == nil {
		t.Fatal("unadmitted phase appeared without explicit authored binding")
	}
	if err := journal.Admit(t.Context(), "pre-exclusion-approval.json", []byte("{}\n")); err == nil {
		t.Fatal("different authored bytes were admitted")
	}
	if err := journal.Admit(t.Context(), "pre-exclusion-approval.json", raw); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := journal.Revalidate(t.Context()); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("closed custody remained usable")
	}
}
