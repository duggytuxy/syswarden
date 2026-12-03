//go:build linux

package system

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAPKRecoveryClosureRetainsExclusionThroughDurablePending(t *testing.T) {
	for _, failure := range []string{"none", "write", "short-write", "file-sync", "file-close", "pending-directory-sync", "link", "publication-directory-sync", "unlink", "no-post-unlink-sync", "source-close", "database-close", "policy-close", "payload-close", "preparation-close"} {
		t.Run(failure, func(t *testing.T) {
			directory := apkRecoveryJournalFixture(t)
			journal, err := captureAPKRecoveryJournal(t.Context(), directory, false)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			source := filepath.Join(t.TempDir(), "source")
			if err := os.WriteFile(source, []byte("#!/bin/sh\nexit 0\n"), 0750); err != nil { // #nosec G306 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			if err := os.Chmod(source, 0750); err != nil { // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			executable, err := os.OpenFile(source, os.O_RDWR, 0) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			defer executable.Close()
			lockPath := filepath.Join(t.TempDir(), "publication-lock")
			lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			exclusion := func() {
				t.Helper()
				if err := exec.Command(source).Run(); !errors.Is(err, syscall.ETXTBSY) {
					t.Fatalf("source was not excluded by the held inode: %v", err)
				}
				contender, err := os.OpenFile(lockPath, os.O_RDWR, 0) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil {
					t.Fatal(err)
				}
				defer contender.Close()
				if err := syscall.Flock(int(contender.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
					t.Fatalf("publication actor entered before durable closure: %v", err)
				}
			}
			injected := errors.New("controlled closure failure")
			ops := apkRecoveryClosureDefaultIO()
			baseWrite := ops.write
			ops.write = func(f *os.File, raw []byte) (int, error) {
				exclusion()
				if failure == "write" {
					return 0, injected
				}
				if failure == "short-write" {
					n, e := baseWrite(f, raw[:len(raw)/2])
					return n, e
				}
				return baseWrite(f, raw)
			}
			baseSync := ops.syncFile
			ops.syncFile = func(f *os.File) error {
				exclusion()
				if failure == "file-sync" {
					return injected
				}
				return baseSync(f)
			}
			baseClose := ops.closeFile
			ops.closeFile = func(f *os.File) error {
				exclusion()
				err := baseClose(f)
				if failure == "file-close" {
					return errors.Join(err, injected)
				}
				return err
			}
			syncs := 0
			released := false
			baseDirectorySync := ops.syncDirectory
			ops.syncDirectory = func(d *pinnedServiceDirectory) error {
				syncs++
				if !released {
					exclusion()
				}
				phase := map[int]string{1: "pending-directory-sync", 2: "publication-directory-sync", 3: "no-post-unlink-sync"}[syncs]
				if failure == phase {
					return injected
				}
				return baseDirectorySync(d)
			}
			baseLink := ops.link
			ops.link = func(a int, b string, c int, d string, e int) error {
				if failure == "link" {
					return injected
				}
				return baseLink(a, b, c, d, e)
			}
			baseUnlink := ops.unlink
			ops.unlink = func(a int, b string, c int) error {
				if failure == "unlink" {
					return injected
				}
				return baseUnlink(a, b, c)
			}
			closes := []string{}
			closeResources := func() error {
				exclusion()
				if syncs != 1 {
					t.Fatalf("resources closed before the pending directory sync: %d", syncs)
				}
				if _, err := directory.root.Lstat("pre-exclusion-closed.json"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("positive closure preceded resource closure")
				}
				var result error
				for _, name := range []string{"source-close", "database-close", "policy-close", "payload-close", "preparation-close"} {
					closes = append(closes, name)
					if failure == name {
						result = errors.Join(result, injected)
					}
				}
				result = errors.Join(result, executable.Close(), syscall.Flock(int(lock.Fd()), syscall.LOCK_UN))
				released = true
				return result
			}
			raw := []byte("{\"closed\":true}\n")
			err = completeAPKRecoveryClosureUsing(t.Context(), journal, "pre-exclusion-closed.json", raw, func() error { return nil }, closeResources, ops)
			if failure == "none" || failure == "no-post-unlink-sync" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := directory.root.Lstat("pre-exclusion-closed.json.pending"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("successful closure retained pending debt")
				}
				if syncs != 2 {
					t.Fatalf("closure performed fallible work after pending unlink: %d syncs", syncs)
				}
				if err := exec.Command(source).Run(); err != nil { // #nosec G204 -- Execute only the fixed private fixture script to verify that recovery restores its execution permission.
					t.Fatalf("original source did not regain execution after closure: %v", err)
				}
			} else {
				if err == nil {
					t.Fatal("controlled write, sync or close failure was lost")
				}
				if failure == "short-write" && !errors.Is(err, io.ErrShortWrite) {
					t.Fatal(err)
				}
				if failure != "short-write" && !errors.Is(err, injected) {
					t.Fatal(err)
				}
				if _, err := directory.root.Lstat("pre-exclusion-closed.json.pending"); err != nil {
					t.Fatal("failed closure did not retain pending debt")
				}

				replay := completeAPKRecoveryClosureUsing(t.Context(), journal, "pre-exclusion-closed.json", raw, func() error { return nil }, func() error { t.Fatal("replay released resources"); return nil }, apkRecoveryClosureDefaultIO())
				if replay == nil {
					t.Fatal("failed closure was silently overwritten or replayed")
				}
			}
			if released && len(closes) != 5 {
				t.Fatal("a close failure hid later resource close attempts")
			}
		})
	}
}
func TestAPKRecoveryClosureRechecksCompleteInventoryAfterPendingWrite(t *testing.T) {
	for _, change := range []string{"insert", "remove", "replace"} {
		t.Run(change, func(t *testing.T) {
			directory := apkRecoveryJournalFixture(t)
			journal, err := captureAPKRecoveryJournal(t.Context(), directory, false)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			checks := 0
			check := func() error {
				checks++
				if checks != 2 {
					return nil
				}
				path := directory.file.Name()
				switch change {
				case "insert":
					return os.WriteFile(filepath.Join(path, "late.json"), []byte("{}\n"), 0600)
				case "remove":
					return os.Remove(filepath.Join(path, "execution-plan.json"))
				default:
					raw, err := os.ReadFile(filepath.Join(path, "execution-plan.json")) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					if err != nil {
						return err
					}
					replacement := filepath.Join(t.TempDir(), "replacement")
					if err := os.WriteFile(replacement, raw, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						return err
					}
					return os.Rename(replacement, filepath.Join(path, "execution-plan.json"))
				}
			}
			err = completeAPKRecoveryClosure(t.Context(), journal, "pre-exclusion-closed.json", []byte("{}\n"), check, func() error { t.Fatal("evidence drift reached resource release"); return nil })
			if err == nil {
				t.Fatal("late complete-inventory drift published recovery closure")
			}
			if _, err := directory.root.Lstat("pre-exclusion-closed.json"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unverified closure was positively published")
			}
		})
	}
}

// The final positive proof is durable before cleanup. A crash may restore the
// pending link because cleanup persistence is deliberately not claimed.
func TestAPKRecoveryClosureReturnedPendingAfterCrashBlocksAdmission(t *testing.T) {
	directory, digest := apkPreExclusionClosureFixture(t, false)
	raw, err := readAPKTransitionBytes(directory, "pre-exclusion-closed.json", 32768)
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.root.Remove("pre-exclusion-closed.json"); err != nil {
		t.Fatal(err)
	}
	journal, err := captureAPKRecoveryJournal(t.Context(), directory, false)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if err := completeAPKRecoveryClosure(t.Context(), journal, "pre-exclusion-closed.json", raw, func() error { return nil }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := validateAPKPreExclusionClosure(directory, digest); err != nil {
		t.Fatal("completed proof was not admitted", err)
	}
	final := filepath.Join(directory.file.Name(), "pre-exclusion-closed.json")
	pending := final + ".pending"
	if err := os.Link(final, pending); err != nil {
		t.Fatal(err)
	}
	finalInfo, err := os.Lstat(final)
	if err != nil {
		t.Fatal(err)
	}
	pendingInfo, err := os.Lstat(pending)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(finalInfo, pendingInfo) || finalInfo.Sys().(*syscall.Stat_t).Nlink != 2 {
		t.Fatal("crash fixture did not restore the exact pending inode link")
	}
	if err := validateAPKPreExclusionClosure(directory, digest); err == nil {
		t.Fatal("returned durable pending debt authorized activation after a crash")
	}
}

func TestAPKRecoveryClosureObserverFailurePreservesCommittedOutcome(t *testing.T) {
	for _, committed := range []bool{false, true} {
		directory, err := openExistingPinnedServiceDirectory(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := closeAPKExecutionDirectory(directory); err != nil {
			t.Fatal(err)
		}
		err = closeAPKRecoveryObserver(directory, committed)
		if !errors.Is(err, os.ErrClosed) {
			t.Fatal("observer close cause was lost", err)
		}
		completed := strings.HasPrefix(err.Error(), "APK recovery completed; final read-only journal cleanup failed:")
		if completed != committed {
			t.Fatal("observer close failure changed the actual recovery outcome", err)
		}
	}
}
