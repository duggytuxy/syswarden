//go:build linux

package cronstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func TestPrivateCronLeaseRejectsUnsafeAssetWithoutChanges(t *testing.T) {
	for _, kind := range []string{"absent", "mode", "content", "symlink", "hardlink", "fifo", "writable-parent"} {
		t.Run(kind, func(t *testing.T) {
			options, path := testCronOptions(t, &testLegacyReader{})
			lockPath := filepath.Join(options.RootPath, WriterLockRelativePath)
			var err error
			switch kind {
			case "absent":
				err = os.Remove(lockPath)
			case "mode":
				err = os.Chmod(lockPath, 0644) // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			case "content":
				err = os.WriteFile(lockPath, []byte("administrator content\n"), 0600)
			case "hardlink":
				err = os.Link(lockPath, lockPath+".administrator")
			case "symlink":
				if err = os.Rename(lockPath, lockPath+".administrator"); err == nil {
					err = os.Symlink("cron-writer.lock.administrator", lockPath)
				}
			case "fifo":
				if err = os.Remove(lockPath); err == nil {
					err = syscall.Mkfifo(lockPath, 0600)
				}
			case "writable-parent":
				err = os.Chmod(filepath.Dir(lockPath), 0770) // #nosec G302 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
			}
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			before := snapshotCronLockFiles(t, root)
			lease, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
			if lease != nil {
				_ = lease.Close()
				t.Fatal("unsafe asset acquired")
			}
			if err == nil {
				t.Fatal("unsafe private lock accepted")
			}
			if kind == "absent" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("missing asset lost explicit historical-migration distinction", err)
			}
			if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
				t.Fatal("private lease refusal changed scheduling")
			}
		})
	}
}

func TestPrivateCronLeaseRevalidatesExactCustody(t *testing.T) {
	for _, kind := range []string{"replacement", "same-byte-write", "restored-content", "mode", "parent-replacement", "closed"} {
		t.Run(kind, func(t *testing.T) {
			options, _ := testCronOptions(t, &testLegacyReader{})
			lease, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			if err = lease.Validate(); err != nil {
				t.Fatal(err)
			}
			lockPath := filepath.Join(options.RootPath, WriterLockRelativePath)
			switch kind {
			case "replacement":
				if err = os.Rename(lockPath, lockPath+".old"); err == nil {
					err = os.WriteFile(lockPath, []byte(WriterLockContent), 0600)
				}
			case "same-byte-write":
				err = os.WriteFile(lockPath, []byte(WriterLockContent), 0600)
			case "restored-content":
				info, statErr := lease.file.Stat()
				if statErr != nil {
					t.Fatal(statErr)
				}
				if err = os.WriteFile(lockPath, []byte("changed"), 0600); err == nil {
					err = os.WriteFile(lockPath, []byte(WriterLockContent), 0600)
				}
				if err == nil {
					err = os.Chtimes(lockPath, info.ModTime(), info.ModTime())
				}
			case "mode":
				err = os.Chmod(lockPath, 0400)
			case "parent-replacement":
				parent := filepath.Dir(lockPath)
				if err = os.Rename(parent, parent+".old"); err == nil {
					err = os.Mkdir(parent, 0700)
				}
				if err == nil {
					err = os.WriteFile(lockPath, []byte(WriterLockContent), 0600)
				}
			case "closed":
				err = lease.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = lease.Validate(); err == nil {
				t.Fatal("changed private custody remained valid")
			}
		})
	}
}

func TestPublicCronDirectoryFlockCannotBlockPrivateWriter(t *testing.T) {
	options, path := testCronOptions(t, &testLegacyReader{})
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	public, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	if err = syscall.Flock(int(public.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := syscall.Flock(int(public.Fd()), syscall.LOCK_UN); err != nil {
			t.Error(err)
		}
	}()
	options.RandomMinute = func() (int, error) { return 17, nil }
	if _, err = ReconcileFeed(options); err != nil {
		t.Fatal("public readable inode still controls writer availability", err)
	}
	inspection, _, err := PreflightForActivation(options, false)
	if err != nil || !inspection.OwnedFeed || inspection.FeedMinute != 17 {
		t.Fatal("private writer result was not verifiable", inspection, err)
	}
}

func TestPrivateCronWriterRechecksLifecycleUnderLease(t *testing.T) {
	for _, kind := range []string{"missing-observer", "native-debt", "late-removal", "replaced-lease"} {
		t.Run(kind, func(t *testing.T) {
			options, path := testCronOptions(t, &testLegacyReader{})
			root, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			before := snapshotCronLockFiles(t, root)
			options.RandomMinute = func() (int, error) { return 17, nil }
			calls := 0
			blocked := false
			options.RevalidateLifecycle = func() error {
				calls++
				other, err := AcquireWriterLease(options.RootPath, options.FileOwnerUID, options.FileOwnerGID)
				if other != nil {
					_ = other.Close()
					t.Fatal("lifecycle observer ran outside writer custody")
				}
				if !errors.Is(err, syscall.EWOULDBLOCK) {
					t.Fatal("writer lease was not retained", err)
				}
				if blocked {
					return errors.New("native or removal lifecycle debt")
				}
				return nil
			}
			switch kind {
			case "missing-observer":
				options.RevalidateLifecycle = nil
			case "native-debt":
				blocked = true
			case "late-removal":
				options.beforeMutation = func() { blocked = true }
			case "replaced-lease":
				options.beforeMutation = func() {
					lockPath := filepath.Join(options.RootPath, WriterLockRelativePath)
					if err := os.Rename(lockPath, lockPath+".old"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(lockPath, []byte(WriterLockContent), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err = ReconcileFeed(options); err == nil {
				t.Fatal("changed lifecycle allowed scheduling mutation")
			}
			if kind != "missing-observer" && calls == 0 {
				t.Fatal("missing lifecycle observation")
			}
			if !reflect.DeepEqual(before, snapshotCronLockFiles(t, root)) {
				t.Fatal("refused writer changed scheduling")
			}
		})
	}
}
