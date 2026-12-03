//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Four distinct inert child pidfds exercise kernel reaping and session lifetime.
// Original role metadata and signed archives remain component fixtures. This is
// not an authenticated native role-constructor or complete descendant proof.
func apkHostRecoveryBridgeFixture(t *testing.T, live bool, configure ...func(string)) (*apkHostRestoreFixture, *apkRemovalKeeperBridge) {
	t.Helper()
	f := apkHostRestoreTestFixture(t, func(host string) {
		for _, setup := range configure {
			setup(host)
		}
	}, func(host string, record *apkRemovalKeeperJournalRecord) {
		if err := os.MkdirAll(filepath.Join(host, apkTransitionGateDirectory), 0700); err != nil {
			t.Fatal(err)
		}
		name := apkTransitionGateDirectory + "/" + apkRemovalGateName
		if err := writeSystemTestFileAt(host, name, []byte("#!/bin/sh\n# Inert original recovery gate.\nexit 1\n"), 0755); err != nil {
			t.Fatal(err)
		}
		// Set the exact hook mode independently of the caller's private umask.
		if err := chmodSystemTestPathAt(host, name, 0755); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(host)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		gate, err := readAPKNativeHook(root, name)
		if err != nil {
			t.Fatal(err)
		}
		hooks, err := captureAPKRemovalHooks(t.Context(), host, &gate)
		if err != nil {
			t.Fatal(err)
		}
		record.Plan.Gate = gate
		record.Plan.Hooks = *hooks
	})
	if err := f.lease.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := f.journal.originalSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	c := &apkRemovalKeeperRecovery{host: f.host, plan: f.journal.record.Plan, snapshot: snapshot}
	store, err := openAPKRemovalStore(t.Context(), f.host, false)
	if err != nil {
		t.Fatal(err)
	}
	b := &apkRemovalKeeperBridge{host: f.host, recovery: c, journal: f.journal, store: store}
	t.Cleanup(func() { _ = b.Close() })
	for range 4 {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		t.Cleanup(cancel)
		child := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestAPKRemovalKeeperExitHelper$", "-test.timeout=15s")
		child.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_EXIT=inert-v1")
		child.WaitDelay = time.Second
		input, err := child.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = input.Close()
			if child.ProcessState == nil {
				_ = child.Process.Kill()
				_ = child.Wait()
			}
		})
		fd, err := unix.PidfdOpen(child.Process.Pid, 0)
		if err != nil {
			t.Fatal(err)
		}
		c.handles = append(c.handles, os.NewFile(uintptr(fd), "inert-distinct-role"))
		if !live {
			if err = errors.Join(input.Close(), child.Wait()); err != nil {
				t.Fatal(err)
			}
		}
	}
	return f, b
}

func TestAPKHostRestorationBridgeOwnsRecoveryLeaseThroughPublication(t *testing.T) {
	f, b := apkHostRecoveryBridgeFixture(t, false)
	original, err := os.ReadFile(filepath.Join(f.journal.path, "original.json"))
	if err != nil {
		t.Fatal(err)
	}
	session, err := b.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	review, err := session.Review(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"review", "applied"} {
		if phase == "applied" {
			if err = session.Apply(t.Context(), apkTransitionDigest(review)); err != nil {
				t.Fatal(err)
			}
			f.assertOriginalFiles(t)
		}
		other, e := openAPKDatabaseLock(t.Context(), f.host, &f.journal.record.Plan.Lock, true)
		if other != nil {
			_ = other.Close()
		}
		if !errors.Is(e, unix.EWOULDBLOCK) {
			t.Fatal("coordinator released native exclusion", phase, e)
		}
	}
	if _, err = b.ObserveLoss(t.Context()); err == nil {
		t.Fatal("restoration reused as unchanged-host observation")
	}
	if _, err = os.Lstat(filepath.Join(f.journal.path, "keeper-loss-observed.json")); !os.IsNotExist(err) {
		t.Fatal("restored host was labeled unchanged", err)
	}
	after, err := os.ReadFile(filepath.Join(f.journal.path, "original.json"))
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("original journal changed", err)
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = session.Review(t.Context()); err == nil {
		t.Fatal("closed bridge retained review authority")
	}
	if err = session.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
		t.Fatal("closed bridge retained mutation authority")
	}
	lock, err := openAPKDatabaseLock(t.Context(), f.host, &f.journal.record.Plan.Lock, true)
	if err != nil {
		t.Fatal("bridge leaked recovery lock", err)
	}
	_ = lock.Close()
	inspect, err := inspectAPKRemovalRecoveryWithKeys(t.Context(), f.host, f.journal.digest, f.original.keys)
	if err != nil || !inspect.RecoveryRequired || inspect.MutationAuthorized {
		t.Fatal("host recovery invented terminal completion", inspect, err)
	}
}

func TestAPKHostRestorationBridgeRefusesUnprovenEntry(t *testing.T) {
	for _, kind := range []string{"live-role", "missing-handle", "closed-handle", "foreign-host", "guard", "missing-guard", "untrusted-key", "hook-changed", "database-changed", "already-attempted", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			f, b := apkHostRecoveryBridgeFixture(t, kind == "live-role")
			guard := func(context.Context) error { return nil }
			keys := f.original.keys
			ctx := t.Context()
			switch kind {
			case "missing-handle":
				_ = b.recovery.handles[3].Close()
				b.recovery.handles = b.recovery.handles[:3]
			case "closed-handle":
				_ = b.recovery.handles[0].Close()
			case "foreign-host":
				b.recovery.host = t.TempDir()
			case "guard":
				guard = func(context.Context) error { return errors.New("independent exclusion is unavailable") }
			case "missing-guard":
				guard = nil
			case "untrusted-key":
				keys = nil
			case "hook-changed":
				if err := writeSystemTestFileAt(f.host, filepath.Join(apkTransitionGateDirectory, apkRemovalGateName), []byte("# administrator changed gate\n"), 0755); err != nil {
					t.Fatal(err)
				}
			case "database-changed":
				if err := os.WriteFile(filepath.Join(f.host, "lib/apk/db/installed"), []byte("changed\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "already-attempted":
				b.attempted = true
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			s, err := b.BeginHostRestoration(ctx, keys, guard)
			if s != nil {
				_ = s.Close()
			}
			if err == nil {
				t.Fatal("unproven bridge admitted")
			}
			for _, name := range apkHostRestoreFixturePaths {
				if _, err := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(err) {
					t.Fatal("refused entry published host state", name, err)
				}
			}
			if _, err := os.Lstat(filepath.Join(f.journal.path, apkRemovalReapedLeaf)); !os.IsNotExist(err) {
				t.Fatal("refused entry recorded original reaping", err)
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(f.journal.path), f.journal.digest+"-host-restoration")); !os.IsNotExist(err) {
				t.Fatal("refused entry created a recovery attempt", err)
			}
		})
	}
}

func TestAPKHostRestorationBridgeStopsWhenItsCustodyChanges(t *testing.T) {
	for _, kind := range []string{"hook", "store", "role-handle", "guard", "approval", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			f, b := apkHostRecoveryBridgeFixture(t, false)
			allow := true
			s, err := b.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error {
				if !allow {
					return errors.New("consumer custody lost")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			review, err := s.Review(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			approval := apkTransitionDigest(review)
			ctx := t.Context()
			switch kind {
			case "hook":
				if err := writeSystemTestFileAt(f.host, filepath.Join(apkTransitionGateDirectory, "administrator-hook"), []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
					t.Fatal(err)
				}
			case "store":
				if err := chmodSystemTestPathAt(f.host, systemFixtureRelative(t, f.host, b.store.paths[3]), 0750); err != nil {
					t.Fatal(err)
				}
			case "role-handle":
				_ = b.recovery.handles[1].Close()
			case "guard":
				allow = false
			case "approval":
				approval = strings.Repeat("0", 64)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err = s.Apply(ctx, approval); err == nil {
				t.Fatal("changed bridge custody accepted")
			}
			if !s.closed || !s.restorer.closed || s.lease.lock != nil {
				t.Fatal("failed session leaked publisher or lock")
			}
			for _, name := range apkHostRestoreFixturePaths {
				if _, err := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(err) {
					t.Fatal("failed custody published host state", name, err)
				}
			}
		})
	}
}

func TestAPKHostRestorationBridgeRetainsPartialPublicationWhenCustodyIsLost(t *testing.T) {
	for _, kind := range []string{"guard", "hook", "role-handle"} {
		t.Run(kind, func(t *testing.T) {
			f, b := apkHostRecoveryBridgeFixture(t, false)
			allow := true
			s, err := b.BeginHostRestoration(t.Context(), f.original.keys, func(context.Context) error {
				if !allow {
					return errors.New("independent consumers no longer excluded")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			review, err := s.Review(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			s.restorer.publish = func(a int, c string, d int, e string, flags uint) error {
				calls++
				if calls != 1 {
					t.Fatal("published after custody loss")
				}
				if err := unix.Renameat2(a, c, d, e, flags); err != nil {
					return err
				}
				switch kind {
				case "guard":
					allow = false
				case "hook":
					return writeSystemTestFileAt(f.host, filepath.Join(apkTransitionGateDirectory, "administrator-hook"), []byte("#!/bin/sh\nexit 1\n"), 0755)
				case "role-handle":
					return b.recovery.handles[2].Close()
				}
				return nil
			}
			if err = s.Apply(t.Context(), apkTransitionDigest(review)); err == nil {
				t.Fatal("partial recovery accepted after custody loss")
			}
			if calls != 1 || !s.closed || s.lease.lock != nil {
				t.Fatal("partial session did not close its publisher and lease")
			}
			first := apkHostRestoreFixturePaths[0]
			raw, err := os.ReadFile(filepath.Join(f.host, first))
			if err != nil || !bytes.Equal(raw, f.files[first]) {
				t.Fatal("already published original was discarded", err)
			}
			for _, name := range apkHostRestoreFixturePaths[1:] {
				if _, err := os.Lstat(filepath.Join(f.host, name)); !os.IsNotExist(err) {
					t.Fatal("subsequent entry published", name, err)
				}
			}
			if _, err := os.Lstat(filepath.Join(f.journal.path, "keeper-loss-observed.json")); !os.IsNotExist(err) {
				t.Fatal("partial recovery invented unchanged-host observation", err)
			}
		})
	}
}
