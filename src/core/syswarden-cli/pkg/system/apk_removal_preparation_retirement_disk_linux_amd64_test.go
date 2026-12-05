//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"syswarden-cli/pkg/preparationdebt"
)

// Only the filesystem component is exercised here. These bounded arbitrary
// archive bytes are not a valid phase chain and cannot construct a live store,
// approve image effects or produce an authenticated retirement response.
func apkRetirementDiskFixture(t *testing.T) *apkRetirementDisk {
	t.Helper()
	return apkRetirementDiskFixtureCount(t, 14)
}

func apkRetirementDiskFixtureCount(t *testing.T, receipts int) *apkRetirementDisk {
	t.Helper()
	return apkRetirementDiskFixtureCountAt(t, t.TempDir(), receipts)
}

func apkRetirementDiskFixtureCountAt(t *testing.T, parentPath string, receipts int) *apkRetirementDisk {
	t.Helper()
	active := filepath.Join(parentPath, filepath.Base(preparationdebt.ActiveRoot))
	tx := "attempt-" + strings.Repeat("a", 64)
	if err := os.MkdirAll(filepath.Join(active, tx), 0700); err != nil {
		t.Fatal(err)
	}
	pin := func(path string) *pinnedServiceDirectory {
		d, err := openExistingPinnedServiceDirectory(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.file.Close(); _ = d.root.Close() })
		return d
	}
	d := &apkRetirementDisk{parent: pin(parentPath), source: pin(active), transactionDirectory: pin(filepath.Join(active, tx)), transaction: tx, sourceFiles: map[string]apkRetirementFile{}}
	d.owner = d
	if err := unix.Flock(d.source.fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.close() })
	for i := 0; i <= receipts; i++ {
		name := "head.log"
		if i > 0 {
			name = fmt.Sprintf("%s/receipt-%06d.json", tx, i)
		}
		raw := []byte(fmt.Sprintf("bounded filesystem component record %d\n", i))
		f, err := d.source.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		if _, err = f.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(f.Chmod(0400), f.Sync()); err != nil {
			t.Fatal(err)
		}
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		d.sourceFiles[name] = apkRetirementFile{file: f, identity: apkRemovalHostIdentity(info), sha: preparationdebt.Digest(raw)}
	}
	a, err := d.source.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.transactionDirectory.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	d.sourceIdentity, d.transactionIdentity = apkRetirementDirectoryIdentity(a), apkRetirementDirectoryIdentity(b)
	d.intent = preparationdebt.Intent{HeadSHA256: d.sourceFiles["head.log"].sha, TerminalReceiptSHA256: d.sourceFiles[fmt.Sprintf("%s/receipt-%06d.json", tx, receipts)].sha, ScopeSHA256: strings.Repeat("b", 64)}
	return d
}

func TestAPKRetirementDiskOriginalDescriptorsAndOrdering(t *testing.T) {
	d := apkRetirementDiskFixture(t)
	ctx := context.Background()
	if err := d.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if !d.prepared || d.renamed || d.committed || len(d.records) != 2 {
		t.Fatal("pending intent phase differs")
	}
	if _, err := d.parent.root.Lstat(filepath.Base(preparationdebt.ActiveRoot)); err != nil {
		t.Fatal(err)
	}
	competitor, err := d.parent.root.Open(filepath.Base(preparationdebt.CatalogRoot))
	if err != nil {
		t.Fatal(err)
	}
	defer competitor.Close()
	if err := unix.Flock(int(competitor.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("original catalog exclusion not held: %v", err)
	}
	if err := d.archive(ctx); err != nil {
		t.Fatal(err)
	}
	if !d.renamed || d.committed {
		t.Fatal("rename incorrectly committed")
	}
	if _, err := d.parent.root.Lstat(filepath.Base(preparationdebt.ActiveRoot)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active name remains: %v", err)
	}
	if _, err := d.entry.root.Lstat("commit.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("commit preceded post-rename durability")
	}
	if err := d.commit(ctx); err != nil {
		t.Fatal(err)
	}
	if !d.committed || len(bytes.Split(bytes.TrimSuffix(d.headRaw, []byte{'\n'}), []byte{'\n'})) != 2 {
		t.Fatal("committed original head differs")
	}
	var intent preparationdebt.Intent
	if err := decodeAPKTransitionJSON(d.records["entry-000001/intent.json"].raw, &intent); err != nil {
		t.Fatal(err)
	}
	if intent.SourceRoot.Inode != d.sourceIdentity.Inode || len(intent.Objects) != 16 {
		t.Fatal("archive descriptor inventory detached")
	}
	before := bytes.Clone(d.headRaw)
	if err := d.initialize(ctx); err == nil {
		t.Fatal("second creation admitted")
	}
	if err := d.archive(ctx); err == nil {
		t.Fatal("second rename admitted")
	}
	if err := d.commit(ctx); err == nil {
		t.Fatal("second commit admitted")
	}
	if !bytes.Equal(before, d.headRaw) {
		t.Fatal("replay changed original head")
	}
	if err := d.close(); err != nil {
		t.Fatal(err)
	}
	if err := d.source.file.Sync(); err != nil {
		t.Fatal("storage close closed borrowed original source", err)
	}
	if err := unix.Flock(int(competitor.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("original catalog reference did not close", err)
	}
}

func TestAPKRetirementDiskPreservesConflictsAndInterruptedBytes(t *testing.T) {
	cases := []string{"existing-empty-catalog", "existing-foreign-catalog", "source-replaced-before-rename", "destination-conflict", "source-recreated-after-rename", "receipt-replaced", "head-partial-write", "commit-name-conflict", "intent-file-closed", "head-descriptor-closed", "entry-sync-failure", "parent-sync-failure-after-rename", "entry-sync-failure-after-rename", "substitution-at-rename-cut", "catalog-lock-lost", "source-lock-lost"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			d := apkRetirementDiskFixture(t)
			ctx := context.Background()
			catalogPath := filepath.Join(d.parent.root.Name(), filepath.Base(preparationdebt.CatalogRoot))
			if strings.HasPrefix(name, "existing-") {
				if err := os.Mkdir(catalogPath, 0700); err != nil {
					t.Fatal(err)
				}
				if name == "existing-foreign-catalog" {
					if err := os.WriteFile(filepath.Join(catalogPath, "administrator"), []byte("preserve"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := d.initialize(ctx); err == nil {
					t.Fatal("existing catalog adopted")
				}
				if name == "existing-foreign-catalog" {
					raw, err := readSystemTestFileAt(catalogPath, "administrator")
					if err != nil || string(raw) != "preserve" {
						t.Fatal("foreign catalog changed", err)
					}
				}
				return
			}
			if err := d.initialize(ctx); err != nil {
				t.Fatal(err)
			}
			var err error
			switch name {
			case "catalog-lock-lost", "source-lock-lost":
				fd := d.catalog.fd
				if name == "source-lock-lost" {
					fd = d.source.fd
				}
				if e := unix.Flock(fd, unix.LOCK_UN); e != nil {
					t.Fatal(e)
				}
				err = d.archive(ctx)
				// A later observation must not repair the lost original flock.
				dir := d.catalog
				if name == "source-lock-lost" {
					dir = d.source
				}
				other, e := dir.root.Open(".")
				if e != nil {
					t.Fatal(e)
				}
				if e = unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
					t.Fatal("lost lock was reacquired", e)
				}
				if e = other.Close(); e != nil {
					t.Fatal(e)
				}
			case "source-replaced-before-rename":
				active := filepath.Join(d.parent.root.Name(), filepath.Base(preparationdebt.ActiveRoot))
				if err := os.Rename(active, active+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(active, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(active, "administrator"), []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
				err = d.archive(ctx)
				raw, e := readSystemTestFileAt(active, "administrator")
				if e != nil || string(raw) != "preserve" {
					t.Fatal("foreign source changed", e)
				}
			case "destination-conflict":
				if err := d.entry.root.Mkdir("archive", 0700); err != nil {
					t.Fatal(err)
				}
				err = d.archive(ctx)
				if _, e := d.parent.root.Lstat(filepath.Base(preparationdebt.ActiveRoot)); e != nil {
					t.Fatal("original source moved despite conflict", e)
				}
			case "source-recreated-after-rename":
				if err := d.archive(ctx); err != nil {
					t.Fatal(err)
				}
				if err := d.parent.root.Mkdir(filepath.Base(preparationdebt.ActiveRoot), 0700); err != nil {
					t.Fatal(err)
				}
				err = d.commit(ctx)
				if _, e := d.parent.root.Lstat(filepath.Base(preparationdebt.ActiveRoot)); e != nil {
					t.Fatal("changed active name removed", e)
				}
			case "receipt-replaced":
				leaf := d.transaction + "/receipt-000001.json"
				raw, e := d.source.root.ReadFile(leaf)
				if e != nil {
					t.Fatal(e)
				}
				if e := d.source.root.Rename(leaf, leaf+".retained"); e != nil {
					t.Fatal(e)
				}
				f, e := d.source.root.OpenFile(leaf, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
				if e != nil {
					t.Fatal(e)
				}
				_, e = f.Write(raw)
				if e != nil {
					t.Fatal(e)
				}
				if e = f.Close(); e != nil {
					t.Fatal(e)
				}
				err = d.archive(ctx)
			case "head-partial-write":
				if _, e := d.head.WriteAt([]byte("partial"), int64(len(d.headRaw))); e != nil {
					t.Fatal(e)
				}
				err = d.archive(ctx)
				info, e := d.head.Stat()
				if e != nil || info.Size() != int64(len(d.headRaw)+7) {
					t.Fatal("partial bytes were repaired", e)
				}
			case "commit-name-conflict":
				if err := d.archive(ctx); err != nil {
					t.Fatal(err)
				}
				f, e := d.entry.root.OpenFile("commit.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = f.Write([]byte("foreign")); e != nil {
					t.Fatal(e)
				}
				if e = f.Close(); e != nil {
					t.Fatal(e)
				}
				err = d.commit(ctx)
				raw, e := d.entry.root.ReadFile("commit.json")
				if e != nil || string(raw) != "foreign" {
					t.Fatal("commit conflict overwritten", e)
				}
			case "intent-file-closed":
				if e := d.records["entry-000001/intent.json"].file.Close(); e != nil {
					t.Fatal(e)
				}
				err = d.archive(ctx)
			case "head-descriptor-closed":
				if e := d.head.Close(); e != nil {
					t.Fatal(e)
				}
				err = d.archive(ctx)

			case "parent-sync-failure-after-rename", "entry-sync-failure-after-rename":
				directory := d.parent
				if name == "entry-sync-failure-after-rename" {
					directory = d.entry
				}
				// An O_PATH directory supports fstat and renameat dirfd resolution but
				// fsync returns EBADF. This is a real storage-component failure after
				// rename, not a callback or a substituted live supervisor owner.
				fd, e := unix.Open(directory.root.Name(), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
				if e != nil {
					t.Fatal(e)
				}
				if e := directory.file.Close(); e != nil {
					t.Fatal(e)
				}
				directory.file = os.NewFile(uintptr(fd), "retirement-sync-failure-directory")
				directory.fd = fd
				err = d.archive(ctx)
				if !d.renamed || !errors.Is(err, unix.EBADF) {
					t.Fatalf("expected actual post-rename fsync refusal: %v", err)
				}
				if _, e := d.entry.root.Lstat("archive"); e != nil {
					t.Fatal("renamed debt lost", e)
				}
				if _, e := d.parent.root.Lstat(filepath.Base(preparationdebt.ActiveRoot)); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("failed rename durability rolled back", e)
				}
			case "substitution-at-rename-cut":
				// Construct the actual disk state left by a privileged source swap in
				// the check-to-rename interval. No live process or ACK is fabricated.
				active := filepath.Base(preparationdebt.ActiveRoot)
				if e := d.parent.root.Rename(active, active+".retained"); e != nil {
					t.Fatal(e)
				}
				if e := d.parent.root.Mkdir(active, 0700); e != nil {
					t.Fatal(e)
				}
				f, e := d.parent.root.OpenFile(active+"/administrator", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = f.Write([]byte("preserve")); e != nil {
					t.Fatal(e)
				}
				if e = f.Close(); e != nil {
					t.Fatal(e)
				}
				if e := unix.Renameat2(d.parent.fd, active, d.entry.fd, "archive", unix.RENAME_NOREPLACE); e != nil {
					t.Fatal(e)
				}
				d.renamed = true
				err = d.check(ctx)
				raw, e := d.entry.root.ReadFile("archive/administrator")
				if e != nil || string(raw) != "preserve" {
					t.Fatal("unexpected renamed bytes changed", e)
				}
				if _, e := d.parent.root.Lstat(active + ".retained"); e != nil {
					t.Fatal("original displaced source lost", e)
				}
			case "entry-sync-failure":
				if err := d.archive(ctx); err != nil {
					t.Fatal(err)
				}
				if e := d.entry.file.Close(); e != nil {
					t.Fatal(e)
				}
				err = d.publish(ctx, d.entry, "commit.json", "entry-000001/commit.json", []byte("complete surviving bytes\n"))
				raw, e := d.entry.root.ReadFile("commit.json")
				if e != nil || string(raw) != "complete surviving bytes\n" {
					t.Fatal("failed sync did not preserve published debt", e)
				}
			}
			if err == nil {
				t.Fatal("interruption or conflict was accepted")
			}
			if d.committed {
				t.Fatal("failed phase claimed committed")
			}
			if _, e := d.catalog.root.Lstat("entry-000001/intent.json"); e != nil {
				t.Fatal("pending intent disappeared", e)
			}
		})
	}
}

func TestAPKRetirementRecordFailedWriteRetainsOriginalName(t *testing.T) {
	d := apkRetirementDiskFixture(t)
	if err := d.initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A canceled call performs no creation. A conflicting immutable record is
	// preserved byte-for-byte; there is no truncate, rename or retry path.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.publish(ctx, d.entry, "cancelled.json", "entry-000001/cancelled.json", []byte("bounded")); err == nil {
		t.Fatal("canceled write succeeded")
	}
	if _, err := d.entry.root.Lstat("cancelled.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("canceled write created a name", err)
	}
	row := d.records["entry-000001/intent.json"]
	if err := d.publish(context.Background(), d.entry, "intent.json", "entry-000001/intent.json", []byte("replacement")); err == nil {
		t.Fatal("existing record overwritten")
	}
	raw, err := io.ReadAll(io.NewSectionReader(row.file, 0, row.identity.Size))
	if err != nil || !bytes.Equal(raw, row.raw) {
		t.Fatal("conflict changed original intent", err)
	}
}

func TestAPKRetirementDirectoryIdentityKeepsPhysicalMetadata(t *testing.T) {
	d := apkRetirementDiskFixture(t)
	for _, dir := range []*pinnedServiceDirectory{d.source, d.transactionDirectory} {
		info, err := dir.file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		got := apkRetirementDirectoryIdentity(info)
		want := apkTransitionStat(info.Sys().(*syscall.Stat_t))
		if got != want || got.Links == 0 || got.Size == 0 || got.ModifiedSec == 0 || got.ChangedSec == 0 {
			t.Fatal("retirement directory lost its full physical metadata", got, want)
		}
		anchor := apkRemovalHostIdentity(info)
		if anchor.Links != 0 || anchor.Size != 0 || anchor.ModifiedSec != 0 || anchor.ModifiedNS != 0 || anchor.ChangedSec != 0 || anchor.ChangedNS != 0 {
			t.Fatal("generic host directory anchor contract changed")
		}
	}
	info, err := d.sourceFiles["head.log"].file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if apkRetirementDirectoryIdentity(nil) != (apkTransitionIdentity{}) || apkRetirementDirectoryIdentity(info) != (apkTransitionIdentity{}) {
		t.Fatal("missing or regular file became a retirement directory")
	}
}
