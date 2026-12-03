//go:build linux

package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"syswarden-cli/pkg/cronstate"
	"testing"
)

func nativeCronAssetFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "usr/lib"), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	return root
}

func provisionCronWriterAsset(root string, guard func() error) error {
	plan, err := observeCronWriterInstallation(root)
	if err != nil {
		return err
	}
	digest, err := plan.digest()
	if err != nil {
		return err
	}
	_, err = prepareCronWriterAsset(root, guard, digest)
	return err
}

func TestSchedulingAssetReviewPrecedesStandalonePublication(t *testing.T) {
	root := nativeCronAssetFixture(t)
	guard := func() error { return nil }
	directory := filepath.Join(root, "usr/lib/syswarden")
	name := filepath.Join(root, cronstate.WriterLockRelativePath)
	for _, digest := range []string{"", "stale"} {
		if published, err := prepareCronWriterAsset(root, guard, digest); err == nil || published {
			t.Fatal("missing approval permitted standalone publication", err)
		}
		if _, err := os.Lstat(directory); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("review changed the filesystem", err)
		}
	}
	plan, err := observeCronWriterInstallation(root)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := plan.digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if published, err := prepareCronWriterAsset(root, guard, stale); err == nil || published {
		t.Fatal("approval adopted a new administrator directory", err)
	}
	if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale approval published an asset", err)
	}
	if err := provisionCronWriterAsset(root, guard); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(directory)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("publication changed the administrator directory", err)
	}
	denied := errors.New("native package must supply its asset")
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := provisionCronWriterAsset(root, func() error { return denied }); !errors.Is(err, denied) {
		t.Fatal("standalone approval replaced native package ownership", err)
	}
	if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("native ownership refusal created the missing asset", err)
	}
}

func TestSchedulingAssetInterruptedBeforePublicationCanBeRetried(t *testing.T) {
	root := nativeCronAssetFixture(t)
	directory := filepath.Join(root, "usr/lib/syswarden")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	interrupted := errors.New("stop before publishing the staged file")
	guard := func() error {
		descriptors, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range descriptors {
			path := filepath.Join("/proc/self/fd", entry.Name())
			target, err := os.Readlink(path)
			if err != nil || filepath.Dir(target) != directory || !strings.HasSuffix(target, " (deleted)") {
				continue
			}
			info, err := os.Stat(path)
			if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(nativeCronWriterContent)) || info.Sys().(*syscall.Stat_t).Nlink != 0 {
				t.Fatal("unexpected staged scheduling asset", err)
			}
			return interrupted
		}
		return nil
	}
	if err := provisionCronWriterAsset(root, guard); !errors.Is(err, interrupted) {
		t.Fatal("did not interrupt the completed, unnamed file", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("interrupted operation left a named file", entries, err)
	}
	if err := provisionCronWriterAsset(root, func() error { return nil }); err != nil {
		t.Fatal("could not retry interrupted publication", err)
	}
}

func TestNativeCronAssetProvisionRetirePreservesNeighborsAndRefusesAmbiguity(t *testing.T) {
	for _, kind := range []string{"ordinary", "neighbor", "modified", "hardlink", "symlink", "busy", "guard-refusal", "scheduling-present", "missing-retry"} {
		t.Run(kind, func(t *testing.T) {
			root := nativeCronAssetFixture(t)
			guard := func() error { return nil }
			if err := provisionCronWriterAsset(root, guard); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(root, nativeCronWriterPath)
			before, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := provisionCronWriterAsset(root, func() error { t.Fatal("existing asset should not acquire creation authority"); return nil }); err != nil {
				t.Fatal(err)
			}
			after, err := os.Stat(name)
			if err != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
				t.Fatal("reinstall changed immutable asset", err)
			}
			neighbor := filepath.Join(filepath.Dir(name), "operator.conf")
			var held *cronstate.WriterLease
			switch kind {
			case "neighbor":
				if err := os.WriteFile(neighbor, []byte("administrator\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "modified":
				if err := os.WriteFile(name, []byte("operator replacement\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(name, neighbor); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(name, neighbor); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(neighbor, name); err != nil {
					t.Fatal(err)
				}
			case "busy":
				held, err = cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
				if err != nil {
					t.Fatal(err)
				}
				defer held.Close()
			case "guard-refusal":
				guard = func() error { return errors.New("removal barrier refused") }
			case "missing-retry":
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			absentCalls := 0
			absent := func(*cronstate.WriterLease) error {
				absentCalls++
				if kind == "scheduling-present" {
					return errors.New("owned scheduling remains")
				}
				return nil
			}
			err = retireCronWriterAsset(root, guard, absent)
			allowed := kind == "ordinary" || kind == "neighbor" || kind == "missing-retry"
			if (err == nil) != allowed {
				t.Fatal(kind, err)
			}
			if allowed {
				if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("asset survived", err)
				}
			} else {
				if _, err := os.Lstat(name); err != nil {
					t.Fatal("refusal lost asset", err)
				}
			}
			if kind == "neighbor" {
				raw, err := os.ReadFile(neighbor) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
				if err != nil || string(raw) != "administrator\n" {
					t.Fatal(err)
				}
			}
			if allowed && absentCalls == 0 {
				t.Fatal("retirement omitted independent absence proof")
			}
		})
	}
}

func TestNativeCronWriterCustodyKeepsBothInodesLockedUntilClosure(t *testing.T) {
	root := nativeCronAssetFixture(t)
	if err := provisionCronWriterAsset(root, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	acquire := func() (nativeCronWriterLease, error) {
		return cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
	}
	source, err := acquire()
	if err != nil {
		t.Fatal(err)
	}
	custody := &nativeCronWriterCustody{source: source, acquire: acquire}
	defer custody.Close()
	path := filepath.Join(root, nativeCronWriterPath)
	old := filepath.Join(root, "old-source-lock")
	if err := os.Rename(path, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(nativeCronWriterContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := custody.Revalidate(false); err == nil {
		t.Fatal("source replacement admitted before boundary")
	}
	if err := custody.Revalidate(true); err != nil {
		t.Fatal(err)
	}
	oldFile, err := os.Open(old) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	defer oldFile.Close()
	if err := syscall.Flock(int(oldFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal("old inode released early", err)
	}
	if candidate, err := acquire(); err == nil {
		if cleanupErr := candidate.Close(); cleanupErr != nil {
			t.Error("private fixture cleanup:", cleanupErr)
		}
		t.Fatal("candidate inode not held")
	}
	if err := custody.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(oldFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(oldFile.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	candidate, err := acquire()
	if err != nil {
		t.Fatal(err)
	}
	if err := candidate.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStandaloneCronAssetRetirementUsesRealHeldAndAbsentProofs(t *testing.T) {
	for _, kind := range []string{"empty", "owned-schedule", "legacy-schedule", "lock-reappears", "late-owned-schedule"} {
		t.Run(kind, func(t *testing.T) {
			root := nativeCronAssetFixture(t)
			if err := provisionCronWriterAsset(root, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			cronDirectory := filepath.Join(root, "etc/cron.d")
			if err := os.MkdirAll(cronDirectory, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			administrator := filepath.Join(cronDirectory, "administrator")
			if err := os.WriteFile(administrator, []byte("11 4 * * * root /usr/local/sbin/operator-job\n"), 0600); err != nil {
				t.Fatal(err)
			}
			original, err := os.Stat(administrator)
			if err != nil {
				t.Fatal(err)
			}
			lockPath := filepath.Join(root, nativeCronWriterPath)
			oldDescriptor, err := os.Open(lockPath) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			}
			defer oldDescriptor.Close()
			if kind == "owned-schedule" {
				if err := os.WriteFile(filepath.Join(cronDirectory, cronstate.DefaultFileName), []byte("ambiguous owned schedule\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			reappeared := false
			absentGuardCalls := 0
			guard := func() error {
				if kind == "late-owned-schedule" {
					if _, err := os.Lstat(lockPath); errors.Is(err, os.ErrNotExist) {
						absentGuardCalls++
						if absentGuardCalls == 4 {
							return os.WriteFile(filepath.Join(cronDirectory, cronstate.DefaultFileName), []byte("schedule appeared during final lifecycle witness\n"), 0600)
						}
					}
				}
				if kind == "lock-reappears" && !reappeared {
					if _, err := os.Lstat(lockPath); errors.Is(err, os.ErrNotExist) {
						reappeared = true
						return os.WriteFile(lockPath, []byte(nativeCronWriterContent), 0600)
					}
				}
				return nil
			}
			reader := func() (string, bool, error) {
				if kind == "legacy-schedule" {
					return "17 * * * * /opt/syswarden/bin/syswarden-cli update-feeds >/dev/null\n", true, nil
				}
				return "# administrator root crontab\n", true, nil
			}
			options := cronstate.DefaultOptions(reader)
			options.RootPath = root
			options.DirectoryOwnerUID = os.Geteuid()
			options.DirectoryOwnerGID = os.Getegid()
			options.FileOwnerUID = os.Geteuid()
			options.FileOwnerGID = os.Getegid()
			options.RevalidateLifecycle = guard
			heldChecks, absentChecks := 0, 0
			verify := func(lease *cronstate.WriterLease) error {
				if lease != nil {
					heldChecks++
					competing, err := cronstate.AcquireWriterLease(root, os.Geteuid(), os.Getegid())
					if competing != nil {
						if cleanupErr := competing.Close(); cleanupErr != nil {
							t.Error("private fixture cleanup:", cleanupErr)
						}
						t.Fatal("writer exclusion lost before unlink")
					}
					if err == nil {
						t.Fatal("competing writer accepted")
					}
					return lease.VerifyEmptyForRemoval(options)
				}
				absentChecks++
				if err := syscall.Flock(int(oldDescriptor.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
					if err := syscall.Flock(int(oldDescriptor.Fd()), syscall.LOCK_UN); err != nil {
						t.Error(err)
					}
					t.Fatal("old writer inode unlocked before terminal absence proof")
				}
				return cronstate.VerifyAbsentForRemoval(options)
			}
			err = retireCronWriterAsset(root, guard, verify)
			if (err == nil) != (kind == "empty") {
				t.Fatal("real standalone lease composition", kind, err)
			}
			if heldChecks != 1 {
				t.Fatal("missing retained-lease empty proof", heldChecks)
			}
			if kind == "empty" {
				if absentChecks != 1 {
					t.Fatal("missing positive terminal absence", absentChecks)
				}
				if _, err := os.Lstat(lockPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("private lock remains", err)
				}
				if err := syscall.Flock(int(oldDescriptor.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
					t.Fatal("finished retirement did not release old descriptor", err)
				}
				if err := syscall.Flock(int(oldDescriptor.Fd()), syscall.LOCK_UN); err != nil {
					t.Fatal(err)
				}
			} else if kind == "late-owned-schedule" {
				if absentGuardCalls != 4 {
					t.Fatal("late lifecycle witness was not reached", absentGuardCalls)
				}
				if raw, err := os.ReadFile(filepath.Join(cronDirectory, cronstate.DefaultFileName)); err != nil || string(raw) != "schedule appeared during final lifecycle witness\n" { // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal("late schedule was not preserved", err)
				}
			} else if _, err := os.Lstat(lockPath); err != nil {
				t.Fatal("refusal discarded original or reappearing asset", err)
			}
			after, err := os.Stat(administrator)
			if err != nil || !os.SameFile(original, after) {
				t.Fatal("administrator inode changed", err)
			}
			raw, err := os.ReadFile(administrator) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil || string(raw) != "11 4 * * * root /usr/local/sbin/operator-job\n" {
				t.Fatal("administrator schedule changed", err)
			}
		})
	}
}

func TestStandaloneCronAssetRetirementPreservesExchangedParents(t *testing.T) {
	for _, boundary := range []string{"file-unlink", "directory-removal"} {
		t.Run(boundary, func(t *testing.T) {
			root := nativeCronAssetFixture(t)
			if err := provisionCronWriterAsset(root, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(root, "etc/cron.d"), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
				t.Fatal(err)
			}
			parent := filepath.Join(root, "usr/lib/syswarden")
			originalParent := filepath.Join(root, "retained-original-parent")
			substituteParent := filepath.Join(root, "retained-substitute-parent")
			lockPath := filepath.Join(parent, "cron-writer.lock")
			original, err := os.Stat(lockPath)
			if err != nil {
				t.Fatal(err)
			}
			swapped, restored := false, false
			var substitute os.FileInfo
			guard := func() error {
				if boundary == "file-unlink" && swapped && !restored {
					if err := os.Rename(parent, substituteParent); err != nil {
						return err
					}
					if err := os.Rename(originalParent, parent); err != nil {
						return err
					}
					restored = true
				}
				if boundary == "directory-removal" && !swapped {
					if _, err := os.Lstat(lockPath); errors.Is(err, os.ErrNotExist) {
						if err := os.Rename(parent, originalParent); err != nil {
							return err
						}
						if err := os.Mkdir(parent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
							return err
						}
						var err error
						substitute, err = os.Stat(parent)
						if err != nil {
							return err
						}
						swapped = true
					}
				}
				return nil
			}
			options := cronstate.DefaultOptions(func() (string, bool, error) { return "# administrator schedule remains unchanged\n", true, nil })
			options.RootPath = root
			options.FileOwnerUID, options.DirectoryOwnerUID = os.Geteuid(), os.Geteuid()
			options.FileOwnerGID, options.DirectoryOwnerGID = os.Getegid(), os.Getegid()
			options.RevalidateLifecycle = guard
			verify := func(lease *cronstate.WriterLease) error {
				if lease == nil {
					return cronstate.VerifyAbsentForRemoval(options)
				}
				if err := lease.VerifyEmptyForRemoval(options); err != nil {
					return err
				}
				if boundary == "file-unlink" {
					// Model a concurrent administrator exchange after the proof
					// returns, then an ABA restore in the next lifecycle guard.
					if err := os.Rename(parent, originalParent); err != nil {
						return err
					}
					if err := os.Mkdir(parent, 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
						return err
					}
					if err := os.WriteFile(lockPath, []byte("unowned administrator file\n"), 0600); err != nil {
						return err
					}
					var err error
					substitute, err = os.Stat(lockPath)
					if err != nil {
						return err
					}
					swapped = true
				}
				return nil
			}
			if err := retireCronWriterAsset(root, guard, verify); err == nil || !swapped {
				t.Fatal("exchanged mutation parent did not refuse retirement", err)
			}
			if boundary == "file-unlink" {
				if !restored {
					t.Fatal("parent ABA boundary was not exercised")
				}
				after, err := os.Stat(lockPath)
				if err != nil || !os.SameFile(original, after) {
					t.Fatal("original held asset changed", err)
				}
				foreign := filepath.Join(substituteParent, "cron-writer.lock")
				after, err = os.Stat(foreign)
				if err != nil || !os.SameFile(substitute, after) {
					t.Fatal("refusal removed or replaced the displaced administrator inode", err)
				}
				if raw, err := os.ReadFile(foreign); err != nil || string(raw) != "unowned administrator file\n" { // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
					t.Fatal("displaced administrator bytes changed", err)
				}
			} else {
				after, err := os.Stat(parent)
				if err != nil || !os.SameFile(substitute, after) {
					t.Fatal("refusal removed or replaced the unowned empty parent", err)
				}
				if _, err := os.Stat(originalParent); err != nil {
					t.Fatal("original retired parent disappeared", err)
				}
			}
		})
	}
}
