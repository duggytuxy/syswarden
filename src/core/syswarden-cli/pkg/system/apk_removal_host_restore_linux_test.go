//go:build linux

package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var apkHostRestoreFixturePaths = []string{"etc/conf.d/syswarden-core", "etc/init.d/syswarden-core", "etc/nftables.d/syswarden.nft", "etc/syswarden/99-user.toml"}

type apkHostRestoreFixture struct {
	host     string
	journal  *apkRemovalKeeperJournal
	lease    *apkRemovalKeeperRecoveryLease
	original authenticatedAPKCandidate
	files    map[string][]byte
}

// This fixture exercises real file publication and a real private flock. The
// inert original process identities and consumer guard do not establish native
// family admission, service effects or a production recovery coordinator.
func apkHostRestoreTestFixture(t *testing.T, configure func(string), setup ...func(string, *apkRemovalKeeperJournalRecord)) *apkHostRestoreFixture {
	t.Helper()
	host, record, oldSnapshot, _, original := apkKeeperReleaseFixture(t, "syswarden-base")
	snapshotBytes, err := readAPKRemovalOriginalSnapshot(oldSnapshot, record.Plan.SnapshotSHA256, record.Plan.Original)
	if err != nil {
		t.Fatal(err)
	}
	f := &apkHostRestoreFixture{host: host, original: original, files: map[string][]byte{}}
	for _, dir := range []string{"lib/apk/db", "etc/apk", "etc/syswarden", "etc/init.d", "etc/conf.d", "etc/nftables.d", "etc/runlevels/default"} {
		if err = mkdirAllSystemTestAt(host, dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range append(append([]string{}, apkHostRestoreFixturePaths...), "etc/init.d/administrator-service", "etc/nftables.d/administrator.nft", "etc/syswarden/keep.toml") {
		raw := []byte("# inert original fixture: " + name + "\n")
		mode := os.FileMode(0640)
		if strings.HasPrefix(name, "etc/init.d/") {
			mode = 0755
		}
		if err = os.WriteFile(filepath.Join(host, name), raw, mode); err != nil {
			t.Fatal(err)
		}
		f.files[name] = raw
	}
	if err = os.Symlink("../../init.d/syswarden-core", filepath.Join(host, "etc/runlevels/default/syswarden-core")); err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(host)
	}
	for name, raw := range map[string][]byte{"etc/apk/world": snapshotBytes.World, "lib/apk/db/installed": snapshotBytes.Database, "lib/apk/db/lock": nil} {
		if err = os.WriteFile(filepath.Join(host, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, prepare := range setup {
		prepare(host, &record)
	}
	proposal, err := captureAPKDatabaseLock(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	record.Plan.Lock = *proposal
	record.Plan.Original.BootID, err = observeAPKRemovalKeeperBoot()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, digest, err := sealAPKRemovalOriginalSnapshot(record.Plan.Original, snapshotBytes.World, snapshotBytes.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	record.Plan.SnapshotSHA256 = digest
	evidence, err := captureAPKRemovalHostAttributes(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := apkExecutionJSON(evidence)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalHostSHA256 = apkTransitionDigest(raw)
	// Capture after the complete host fixture exists, including its root ancestry.
	record.OriginalPayload, err = captureAPKOriginalPayloadProposalAt(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = apkExecutionJSON(record.OriginalPayload)
	if err != nil {
		t.Fatal(err)
	}
	record.OriginalPayloadSHA256 = apkTransitionDigest(raw)
	raw, err = apkExecutionJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := createAPKRemovalKeeperJournalWithRelease(t.Context(), host, filepath.Join(host, "var/backups/syswarden-apk-removals-v1", apkTransitionDigest(raw)), record, snapshot, evidence, &original)
	if err != nil {
		t.Fatal(err)
	}
	f.journal = journal
	t.Cleanup(func() { _ = f.journal.Close(); _ = f.lease.Close() })
	lock, err := openAPKDatabaseLock(t.Context(), host, proposal, true)
	if err != nil {
		t.Fatal(err)
	}
	planSHA, err := apkRemovalBarrierPlanDigest(record.Plan)
	if err != nil {
		t.Fatal(err)
	}
	f.lease = &apkRemovalKeeperRecoveryLease{lock: lock, Observation: apkRemovalKeeperRecoveryObservation{planSHA, 4, record.Plan.Original.BootID, apkTransitionDigest(snapshotBytes.World), apkTransitionDigest(snapshotBytes.Database)}}
	for _, name := range apkHostRestoreFixturePaths {
		if err = os.Remove(filepath.Join(host, name)); err != nil {
			t.Fatal(err)
		}
	}
	return f
}
func (f *apkHostRestoreFixture) open(t *testing.T, guard func(context.Context) error) *apkRemovalHostRestorer {
	t.Helper()
	if guard == nil {
		guard = func(context.Context) error { return nil }
	}
	r, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, guard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}
func (f *apkHostRestoreFixture) assertOriginalFiles(t *testing.T) {
	t.Helper()
	e, err := f.journal.readHostEvidence()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range e.Entries {
		if raw, ok := f.files[entry.Path]; ok {
			actual, err := os.ReadFile(filepath.Join(f.host, entry.Path))
			if err != nil || !bytes.Equal(raw, actual) {
				t.Fatal("original file not recovered", entry.Path, err)
			}
			info, err := os.Lstat(filepath.Join(f.host, entry.Path))
			if err != nil {
				t.Fatal(err)
			}
			id := apkRemovalHostIdentity(info)
			if id.Mode != entry.Identity.Mode || id.UID != entry.Identity.UID || id.GID != entry.Identity.GID || id.ModifiedSec != entry.Identity.ModifiedSec || id.ModifiedNS != entry.Identity.ModifiedNS || id.Links != 1 {
				t.Fatal("file metadata was not preserved", entry.Path)
			}
		}
	}
}

func TestAPKHostRestorationRecoversMissingConfigServiceAndPersistentRules(t *testing.T) {
	f := apkHostRestoreTestFixture(t, nil)
	r := f.open(t, nil)
	review := r.Review()
	if len(review) == 0 {
		t.Fatal("missing separate review")
	}
	for _, name := range apkHostRestoreFixturePaths {
		if _, err := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(err) {
			t.Fatal("review changed host", err)
		}
	}
	if err := r.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
		t.Fatal(err)
	}
	f.assertOriginalFiles(t)
	if len(r.applied) != len(apkHostRestoreFixturePaths) {
		t.Fatal("incomplete applied receipts")
	}
	if err := r.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
		t.Fatal("idempotent observation failed", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.journal.Close(); err != nil {
		t.Fatal(err)
	}
	inspected, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), f.host, f.journal.digest, f.original.keys)
	if err != nil || inspected == nil || !inspected.RecoveryRequired || inspected.MutationAuthorized || inspected.RuntimeRulesRetained {
		t.Fatal("file restoration invented terminal recovery", inspected, err)
	}
}

func TestAPKHostRestorationRefusesConflictingStateBeforePublication(t *testing.T) {
	for _, kind := range []string{"existing-config", "existing-service", "existing-rules", "new-admin-file", "missing-runtime-directory", "missing-link", "changed-admin-file", "database", "world", "closed-lock", "unlocked-native-ofd", "shared-native-ofd", "wrong-boot", "wrong-lease", "guard", "approval", "nil-guard"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreTestFixture(t, nil)
			guard := func(context.Context) error { return nil }
			var err error
			switch kind {
			case "existing-config", "existing-service", "existing-rules":
				name := map[string]string{"existing-config": "etc/syswarden/99-user.toml", "existing-service": "etc/init.d/syswarden-core", "existing-rules": "etc/nftables.d/syswarden.nft"}[kind]
				err = writeSystemTestFileAt(f.host, name, []byte("administrator replacement\n"), 0640)
			case "new-admin-file":
				err = writeSystemTestFileAt(f.host, "etc/nftables.d/new-admin.nft", []byte("independent policy\n"), 0640)
			case "missing-runtime-directory":
				err = os.Rename(filepath.Join(f.host, "etc/runlevels"), filepath.Join(f.host, "private-runlevels"))
			case "missing-link":
				err = os.Remove(filepath.Join(f.host, "etc/runlevels/default/syswarden-core"))
			case "changed-admin-file":
				err = writeSystemTestFileAt(f.host, "etc/syswarden/keep.toml", []byte("changed administrator choice\n"), 0600)
			case "database":
				err = os.WriteFile(filepath.Join(f.host, "lib/apk/db/installed"), []byte("changed\n"), 0600)
			case "world":
				err = os.WriteFile(filepath.Join(f.host, "etc/apk/world"), []byte("changed\n"), 0600)
			case "closed-lock":
				err = f.lease.Close()
			case "unlocked-native-ofd":
				err = unix.Flock(int(f.lease.lock.file.Fd()), unix.LOCK_UN)
			case "shared-native-ofd":
				err = unix.Flock(int(f.lease.lock.file.Fd()), unix.LOCK_SH)
			case "wrong-boot":
				f.lease.Observation.BootID = "00000000-0000-0000-0000-000000000000"
			case "wrong-lease":
				f.lease.Observation.PlanSHA256 = strings.Repeat("f", 64)
			case "guard":
				guard = func(context.Context) error { return errors.New("consumer exclusion lost") }
			case "nil-guard":
				guard = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			r, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, guard)
			if kind == "approval" {
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				err = r.Apply(t.Context(), strings.Repeat("f", 64))
			}
			if err == nil {
				if r != nil {
					_ = r.Close()
				}
				t.Fatal("conflicting recovery admitted", kind)
			}
			if _, err = os.Lstat(filepath.Join(filepath.Dir(f.journal.path), f.journal.digest+"-host-restoration")); !os.IsNotExist(err) {
				t.Fatal("refusal published an attempt", err)
			}
			if _, err = os.Lstat(filepath.Join(f.host, "etc/conf.d/syswarden-core")); !os.IsNotExist(err) {
				t.Fatal("refusal restored unrelated target", err)
			}
		})
	}
}

func TestAPKHostRestorationRequiresOriginalAttributeEvidence(t *testing.T) {
	for _, where := range []string{"file", "parent"} {
		t.Run(where, func(t *testing.T) {
			f := apkHostRestoreTestFixture(t, func(host string) {
				name := "etc/syswarden/99-user.toml"
				if where == "parent" {
					name = "etc/syswarden"
				}
				if err := unix.Setxattr(filepath.Join(host, name), "user.retained-fixture", []byte("retain this metadata"), 0); err != nil {
					t.Fatal(err)
				}
			})
			if r, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil }); err == nil || r != nil {
				t.Fatal("unsupported original attributes silently discarded")
			}
		})
	}
	host, j, original := apkKeeperReleaseCreate(t, "syswarden-base")
	defer j.Close()
	if r, err := openAPKRemovalHostRestorer(t.Context(), j, host, &apkRemovalKeeperRecoveryLease{}, original.keys, func(context.Context) error { return nil }); err == nil || r != nil {
		t.Fatal("legacy evidence promoted to restoration authority")
	}
}

func TestAPKHostRestorationPreservesTargetCreatedAtPublication(t *testing.T) {
	f := apkHostRestoreTestFixture(t, nil)
	r := f.open(t, nil)
	r.publish = func(oldfd int, old string, newfd int, name string, flags uint) error {
		file, err := openSystemTestFileAt(f.host, apkHostRestoreFixturePaths[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.Write([]byte("administrator won publication race\n"))
		err = errors.Join(err, file.Close())
		if err != nil {
			t.Fatal(err)
		}
		return unix.Renameat2(oldfd, old, newfd, name, flags)
	}
	if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil {
		t.Fatal("publication race overwrote administrator state")
	}
	raw, err := os.ReadFile(filepath.Join(f.host, apkHostRestoreFixturePaths[0]))
	if err != nil || string(raw) != "administrator won publication race\n" {
		t.Fatal("administrator state damaged", err)
	}
	if len(r.applied) != 0 {
		t.Fatal("failed publication claimed progress")
	}
}

func TestAPKHostRestorationResumesExactPublishedInodeAfterInterruption(t *testing.T) {
	f := apkHostRestoreTestFixture(t, nil)
	r := f.open(t, nil)
	review := r.Review()
	r.publish = func(oldfd int, old string, newfd int, name string, flags uint) error {
		if err := unix.Renameat2(oldfd, old, newfd, name, flags); err != nil {
			return err
		}
		return errors.New("injected interruption after atomic publication")
	}
	if err := r.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
		t.Fatal("injected interruption reported success")
	}
	if len(r.prepared) != 1 || len(r.applied) != 0 {
		t.Fatal("unexpected interruption frontier")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	old := f.journal
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	f.journal, err = reopenAPKRemovalKeeperJournal(t.Context(), old.path, old.digest)
	if err != nil {
		t.Fatal(err)
	}
	resumed := f.open(t, nil)
	if !bytes.Equal(review, resumed.Review()) {
		t.Fatal("resume invented a new original plan")
	}
	if err = resumed.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
		t.Fatal(err)
	}
	f.assertOriginalFiles(t)
}

func TestAPKHostRestorationRejectsForeignInodeAndPartialRecoveryJournal(t *testing.T) {
	for _, kind := range []string{"replaced-published-inode", "pending-receipt", "missing-prepared-receipt", "forged-applied-receipt"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreTestFixture(t, nil)
			r := f.open(t, nil)
			r.publish = func(oldfd int, old string, newfd int, name string, flags uint) error {
				if err := unix.Renameat2(oldfd, old, newfd, name, flags); err != nil {
					return err
				}
				return errors.New("interruption")
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil {
				t.Fatal("missing interruption")
			}
			name := apkHostRestoreFixturePaths[0]
			attempt := r.attempt.file.Name()
			var err error
			switch kind {
			case "replaced-published-inode":
				target := filepath.Join(f.host, name)
				err = os.Rename(target, target+".saved")
				if err == nil {
					err = writeSystemTestFileAt(f.host, name, f.files[name], 0640)
				}
			case "pending-receipt":
				err = os.WriteFile(filepath.Join(attempt, ".receipt.pending"), []byte("interrupted"), 0600)
			case "missing-prepared-receipt":
				err = os.Remove(filepath.Join(attempt, r.recordName("prepared", name)))
			case "forged-applied-receipt":
				p := r.prepared[name]
				p.Identity.Inode++
				var raw []byte
				raw, err = apkExecutionJSON(p)
				if err == nil {
					err = os.WriteFile(filepath.Join(attempt, r.recordName("applied", name)), raw, 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = r.Close(); err != nil {
				t.Fatal(err)
			}
			if retry, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil }); err == nil || retry != nil {
				t.Fatal("ambiguous recovery resumed", kind)
			}
		})
	}
}

func TestAPKHostRestorationStopsWhenRecoveryCustodyIsLost(t *testing.T) {
	for _, kind := range []string{"consumer", "native-lock", "unlocked-native-ofd", "shared-native-ofd", "cancelled", "receipt"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreTestFixture(t, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lost := false
			r := f.open(t, func(context.Context) error {
				if lost && kind == "consumer" {
					return errors.New("consumer exclusion lost")
				}
				return nil
			})
			calls := 0
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				if err := unix.Renameat2(a, b, c, d, flags); err != nil {
					return err
				}
				calls++
				lost = true
				switch kind {
				case "native-lock":
					return f.lease.Close()
				case "unlocked-native-ofd":
					return unix.Flock(int(f.lease.lock.file.Fd()), unix.LOCK_UN)
				case "shared-native-ofd":
					return unix.Flock(int(f.lease.lock.file.Fd()), unix.LOCK_SH)
				case "cancelled":
					cancel()
				case "receipt":
					return os.Remove(filepath.Join(r.attempt.root.Name(), "plan.json"))
				}
				return nil
			}
			if err := r.Apply(ctx, apkTransitionDigest(r.Review())); err == nil {
				t.Fatal("lost recovery custody accepted")
			}
			if calls != 1 || !r.failed {
				t.Fatal("restoration continued after custody loss", calls, r.failed)
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil {
				t.Fatal("failed publisher reused")
			}
			if calls != 1 {
				t.Fatal("failed object published another file")
			}
			for _, name := range apkHostRestoreFixturePaths[1:] {
				if _, err := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(err) {
					t.Fatal("subsequent target restored", name, err)
				}
			}
		})
	}
}

func TestAPKHostRestorationRechecksCompletedReceiptsAndAdministratorState(t *testing.T) {
	for _, kind := range []string{"missing-receipt", "changed-plan", "unknown-leaf", "changed-config", "changed-attributes", "new-administrator-file"} {
		t.Run(kind, func(t *testing.T) {
			f := apkHostRestoreTestFixture(t, nil)
			r := f.open(t, nil)
			approval := apkTransitionDigest(r.Review())
			if err := r.Apply(t.Context(), approval); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "missing-receipt":
				err = os.Remove(filepath.Join(r.attempt.root.Name(), r.recordName("applied", r.plan.Files[0])))
			case "changed-plan":
				err = os.WriteFile(filepath.Join(r.attempt.root.Name(), "plan.json"), []byte("{}\n"), 0600)
			case "unknown-leaf":
				err = os.WriteFile(filepath.Join(r.attempt.root.Name(), "unreviewed"), []byte("inert\n"), 0600)
			case "changed-config":
				err = writeSystemTestFileAt(f.host, "etc/syswarden/99-user.toml", []byte("administrator change\n"), 0600)
			case "changed-attributes":
				err = unix.Setxattr(filepath.Join(f.host, "etc/init.d/administrator-service"), "user.changed", []byte("preserve"), 0)
			case "new-administrator-file":
				err = writeSystemTestFileAt(f.host, "etc/nftables.d/new-admin.nft", []byte("independent policy\n"), 0640)
			}
			if err != nil {
				t.Fatal(err)
			}
			r.publish = func(int, string, int, string, uint) error {
				t.Fatal("completed restoration attempted publication")
				return nil
			}
			if err = r.Apply(t.Context(), approval); err == nil {
				t.Fatal("changed completed state accepted")
			}
		})
	}
}

func TestAPKHostRestorationHasOnePinnedPublisher(t *testing.T) {
	f := apkHostRestoreTestFixture(t, nil)
	r := f.open(t, nil)
	if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err != nil {
		t.Fatal(err)
	}
	if other, err := openAPKRemovalHostRestorer(t.Context(), f.journal, f.host, f.lease, f.original.keys, func(context.Context) error { return nil }); err == nil || other != nil {
		t.Fatal("concurrent publisher admitted")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	other := f.open(t, nil)
	if err := other.Apply(t.Context(), apkTransitionDigest(other.Review())); err != nil {
		t.Fatal("completed receipt not independently observable", err)
	}
}

// A fresh observer must reopen durable receipts and independently acquire the
// private native lock. The fixture retains inert role evidence, not a claim of
// production descendant admission or uninterrupted exclusion across restart.
func TestAPKHostRestorationFreshProcessReopensInterruptedPublication(t *testing.T) {
	if os.Getenv("SYSWARDEN_HOST_RESTORE_CHILD") == "private-fixture-v1" {
		host := os.Getenv("SYSWARDEN_HOST_RESTORE_ROOT")
		digest := os.Getenv("SYSWARDEN_HOST_RESTORE_DIGEST")
		key, err := base64.StdEncoding.Strict().DecodeString(os.Getenv("SYSWARDEN_HOST_RESTORE_KEY"))
		if err != nil || len(key) != ed25519.PublicKeySize || !filepath.IsAbs(host) || !validSHA256(digest) {
			t.Fatal("invalid private restart fixture")
		}
		j, err := reopenAPKRemovalKeeperJournal(t.Context(), filepath.Join(host, "var/backups/syswarden-apk-removals-v1", digest), digest)
		if err != nil {
			t.Fatal(err)
		}
		defer j.Close()
		lock, err := openAPKDatabaseLock(t.Context(), host, &j.record.Plan.Lock, true)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		snap, err := j.originalSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		original, err := readAPKRemovalOriginalSnapshot(snap, j.record.Plan.SnapshotSHA256, j.record.Plan.Original)
		if err = errors.Join(err, snap.Close()); err != nil {
			t.Fatal(err)
		}
		planSHA, err := apkRemovalBarrierPlanDigest(j.record.Plan)
		if err != nil {
			t.Fatal(err)
		}
		lease := &apkRemovalKeeperRecoveryLease{lock: lock, Observation: apkRemovalKeeperRecoveryObservation{planSHA, 4, j.record.Plan.Original.BootID, apkTransitionDigest(original.World), apkTransitionDigest(original.Database)}}
		r, err := openAPKRemovalHostRestorer(t.Context(), j, host, lease, map[string]ed25519.PublicKey{testReleaseKeyID: key}, func(context.Context) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if err = r.Apply(t.Context(), apkTransitionDigest(r.Review())); err != nil {
			t.Fatal(err)
		}
		if len(r.applied) != len(r.operations()) {
			t.Fatal("incomplete fresh-process restoration")
		}
		return
	}
	for _, kind := range []string{"regular-files", "directories", "configuration-links"} {
		t.Run(kind, func(t *testing.T) {
			var f *apkHostRestoreFixture
			if kind == "directories" {
				f = apkHostRestoreDirectoryFixture(t)
			} else if kind == "configuration-links" {
				f = apkHostRestoreLinkFixture(t, "99-user.toml", true)
			} else {
				f = apkHostRestoreTestFixture(t, nil)
			}
			r := f.open(t, nil)
			r.publish = func(a int, b string, c int, d string, flags uint) error {
				if err := unix.Renameat2(a, b, c, d, flags); err != nil {
					return err
				}
				return errors.New("simulated observer loss after atomic publication")
			}
			if err := r.Apply(t.Context(), apkTransitionDigest(r.Review())); err == nil {
				t.Fatal("injected loss was not observed")
			}
			digest := f.journal.digest
			journalPath := f.journal.path
			if err := errors.Join(r.Close(), f.lease.Close(), f.journal.Close(), f.original.file.Close()); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(f.original.path); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(f.host, "opt/syswarden")); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestAPKHostRestorationFreshProcessReopensInterruptedPublication$", "-test.timeout=15s")
			cmd.Env = append(os.Environ(), "SYSWARDEN_HOST_RESTORE_CHILD=private-fixture-v1", "SYSWARDEN_HOST_RESTORE_ROOT="+f.host, "SYSWARDEN_HOST_RESTORE_DIGEST="+digest, "SYSWARDEN_HOST_RESTORE_KEY="+base64.StdEncoding.EncodeToString(f.original.keys[testReleaseKeyID]))
			cmd.WaitDelay = time.Second
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("fresh observer failed: %v: %s", err, out)
			}
			journal, err := reopenAPKRemovalKeeperJournal(t.Context(), journalPath, digest)
			if err != nil {
				t.Fatal(err)
			}
			f.journal = journal
			f.assertOriginalFiles(t)
			if kind == "configuration-links" {
				target, err := os.Readlink(filepath.Join(f.host, "etc/syswarden/policy-link"))
				if err != nil || target != "99-user.toml" {
					t.Fatal("fresh observer lost original configuration link", err)
				}
			}
			if kind == "directories" {
				raw, err := os.ReadFile(filepath.Join(f.host, "etc/syswarden/nested/deep/policy.toml"))
				if err != nil || string(raw) != "# retained nested administrator choice\n" {
					t.Fatal("fresh directory observer lost nested original", err)
				}
			}
		})
	}
}
