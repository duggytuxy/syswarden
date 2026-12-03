//go:build linux

package cronstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// startCronLockAttempt always releases the fixture's blocker and joins its
// worker during cleanup, including when an earlier assertion fails.
func startCronLockAttempt(t *testing.T, release func(), operation func() error) <-chan error {
	t.Helper()
	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		result <- operation()
	}()
	t.Cleanup(func() {
		release()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("cron fixture worker did not finish after releasing its blocker")
		}
	})
	return result
}

func requireCronLockBusy(t *testing.T, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("expected immediate busy refusal, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cron operation waited for a held directory lock")
	}
}

func TestFeedAndHAReconcilersRefuseBusyThenSerializeDurably(t *testing.T) {
	options, cronPath := testCronOptions(t, &testLegacyReader{})
	options.RandomMinute = func() (int, error) { return 59, nil }
	entered := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(unblock) }) }
	winnerOptions := options
	winnerOptions.beforeMutation = func() {
		close(entered)
		<-unblock
	}
	winner := startCronLockAttempt(t, release, func() error {
		_, err := ReconcileFeed(winnerOptions)
		return err
	})
	select {
	case <-entered:
	case err := <-winner:
		t.Fatalf("feed writer failed before holding the mutation boundary: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("feed writer did not reach its mutation boundary")
	}
	busy := startCronLockAttempt(t, release, func() error { return ReconcileHA(options, true) })
	requireCronLockBusy(t, busy)
	directory, err := openProtectedDirectory(options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := directory.root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if before := snapshotCronLockFiles(t, directory.root); len(before) != 0 {
		t.Fatalf("busy reconciliation created files before the winning writer was released: %+v", before)
	}
	release()
	if err := <-winner; err != nil {
		t.Fatal(err)
	}
	if err := ReconcileHA(options, true); err != nil {
		t.Fatal("explicit retry after the winner released its lock", err)
	}
	inspection, err := Inspect(options)
	if err != nil {
		t.Fatal(err)
	}
	if !inspection.OwnedFeed || !inspection.OwnedHA || inspection.FeedMinute != 59 {
		t.Fatalf("serialized cron state = %#v", inspection)
	}
	content := readOwned(t, cronPath)
	if strings.Count(content, "update-feeds") != 1 || strings.Count(content, "ha-sync") != 1 {
		t.Fatalf("serialized cron bytes contain duplicate jobs: %q", content)
	}
}

type cronLockFileSnapshot struct {
	Content              string
	Device, Inode, Links uint64
	UID, GID             uint32
	Mode                 os.FileMode
	Modified, Changed    syscall.Timespec
}

func snapshotCronLockFiles(t *testing.T, root *os.Root) map[string]cronLockFileSnapshot {
	t.Helper()
	directory, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	entries, readErr := directory.ReadDir(-1)
	if err := errors.Join(readErr, directory.Close()); err != nil {
		t.Fatal(err)
	}
	result := make(map[string]cronLockFileSnapshot, len(entries))
	for _, entry := range entries {
		info, err := root.Lstat(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		stat, err := unixStat(info)
		if err != nil {
			t.Fatal(err)
		}
		content, err := root.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		result[entry.Name()] = cronLockFileSnapshot{
			Content: string(content), Device: stat.Dev, Inode: stat.Ino, Links: stat.Nlink,
			UID: stat.Uid, GID: stat.Gid, Mode: info.Mode(), Modified: stat.Mtim, Changed: stat.Ctim,
		}
	}
	return result
}

func TestCronOperationsRefuseHeldDirectoryWithoutMutationAndRetry(t *testing.T) {
	operations := []struct {
		name             string
		run              func(Options) error
		wantFeed, wantHA bool
	}{
		{"inspect", func(options Options) error { _, err := Inspect(options); return err }, true, true},
		{"feed", func(options Options) error { _, err := ReconcileFeed(options); return err }, true, true},
		{"disable-feed", DisableFeed, false, true},
		{"disable-ha", func(options Options) error { return ReconcileHA(options, false) }, true, false},
		{"uninstall", RemoveForUninstall, false, false},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			legacy := "# administrator root crontab\n17 2 * * * /usr/local/sbin/administrator-job\n"
			reader := &testLegacyReader{content: legacy, present: true}
			options, _ := testCronOptions(t, reader)
			options.RandomMinute = func() (int, error) { return 23, nil }
			if _, err := ReconcileFeed(options); err != nil {
				t.Fatal(err)
			}
			if err := ReconcileHA(options, true); err != nil {
				t.Fatal(err)
			}
			directory, err := openProtectedDirectory(options)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := directory.root.Close(); err != nil {
					t.Error(err)
				}
			})
			if err := directory.root.WriteFile("administrator", []byte("19 * * * * root /usr/local/sbin/administrator-job\n"), 0600); err != nil {
				t.Fatal(err)
			}
			before := snapshotCronLockFiles(t, directory.root)
			held, err := os.Open(filepath.Join(options.RootPath, WriterLockRelativePath))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := held.Close(); err != nil {
					t.Error(err)
				}
			})
			if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			release := func() {
				once.Do(func() {
					if err := syscall.Flock(int(held.Fd()), syscall.LOCK_UN); err != nil {
						t.Error(err)
					}
				})
			}
			var mutationCalls atomic.Int32
			blockedOptions := options
			blockedOptions.beforeMutation = func() { mutationCalls.Add(1) }
			blockedOptions.beforeReplace = func() { mutationCalls.Add(1) }
			blockedOptions.faultPoint = func(string) { mutationCalls.Add(1) }
			result := startCronLockAttempt(t, release, func() error { return operation.run(blockedOptions) })
			requireCronLockBusy(t, result)
			if mutationCalls.Load() != 0 || !reflect.DeepEqual(before, snapshotCronLockFiles(t, directory.root)) {
				t.Fatal("busy cron operation reached a mutation boundary or changed directory entries")
			}
			release()
			if err := operation.run(options); err != nil {
				t.Fatal("explicit retry after releasing the external lock", err)
			}
			inspection, err := Inspect(options)
			if err != nil || inspection.OwnedFeed != operation.wantFeed || inspection.OwnedHA != operation.wantHA {
				t.Fatal("unexpected scheduling state after retry", inspection, err)
			}
			after := snapshotCronLockFiles(t, directory.root)
			wantFiles := 1
			if operation.wantFeed || operation.wantHA {
				wantFiles++
			}
			if len(after) != wantFiles || before["administrator"] != after["administrator"] {
				t.Fatal("retry changed administrator state or retained unexpected transaction files")
			}
			if content, present, err := reader.read(); err != nil || !present || content != legacy {
				t.Fatal("root crontab changed", err)
			}
		})
	}
}
