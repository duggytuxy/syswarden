//go:build linux

package system

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestFreshAPKConfigurationHoldsPendingUntilNativeCommit(t *testing.T) {
	root := freshAPKFixture(t, true)
	alias := filepath.Join(root, apkLauncherPaths[0])
	wrapper := []byte("#!/bin/sh\n# Administrator command, never product-owned.\nexit 0\n")
	freshAPKFixtureWrite(t, root, apkLauncherPaths[0], wrapper, 0755)
	var calls int
	err := stageFreshAPKLaunchersWithConfigurationAt(t.Context(), root, func() error {
		calls++
		pending := filepath.Join(root, apkLauncherLifecycleRoot, "pending.json")
		if _, err := os.Lstat(pending); err != nil {
			t.Fatal("callback has no live pending exclusion", err)
		}
		if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err == nil {
			t.Fatal("concurrent completion entered retained fresh custody")
		}
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatal("fixed callback did not finish under custody", calls, err)
	}
	if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err == nil {
		t.Fatal("pending intent completed before native registration")
	}
	freshAPKFixtureCommit(t, root, false)
	if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err != nil {
		t.Fatal("post-commit completion refused exact native registration", err)
	}
	actual, err := os.ReadFile(alias) // #nosec G304 -- exact administrator fixture under the test-owned root
	if err != nil || string(actual) != string(wrapper) {
		t.Fatal("fresh configuration adopted or changed administrator alias", err)
	}
	if _, err := os.Lstat(filepath.Join(root, apkLauncherLifecycleRoot, "pending.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful native completion retained pending intent", err)
	}
}

func TestFreshAPKConfigurationRefusesBeforeCallback(t *testing.T) {
	for _, state := range []string{"registered", "pending", "payload", "unsafe-alias"} {
		t.Run(state, func(t *testing.T) {
			root := freshAPKFixture(t, true)
			switch state {
			case "registered":
				freshAPKFixtureCommit(t, root, false)
			case "pending":
				if err := stageFreshAPKLaunchersAt(t.Context(), root); err != nil {
					t.Fatal(err)
				}
			case "payload":
				if err := os.Remove(filepath.Join(root, nativeActivationDescriptorPath)); err != nil {
					t.Fatal(err)
				}
			case "unsafe-alias":
				if err := os.Mkdir(filepath.Join(root, apkLauncherPaths[0]), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := stageFreshAPKLaunchersWithConfigurationAt(t.Context(), root, func() error { t.Fatal("configuration write preceded native proof"); return nil }); err == nil {
				t.Fatal("unsafe fresh state admitted configuration")
			}
		})
	}
}

func TestFreshAPKConfigurationFailureRetainsDebtAndClosesCustody(t *testing.T) {
	for _, mutation := range []string{"callback", "pending-replacement", "database-replacement", "payload", "alias", "journal-member", "cancel"} {
		t.Run(mutation, func(t *testing.T) {
			root := freshAPKFixture(t, true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := errors.New("configuration staging refused")
			err := stageFreshAPKLaunchersWithConfigurationAt(ctx, root, func() error {
				pending := filepath.Join(root, apkLauncherLifecycleRoot, "pending.json")
				switch mutation {
				case "callback":
					return want
				case "cancel":
					cancel()
				case "pending-replacement", "database-replacement":
					path := pending
					if mutation == "database-replacement" {
						path = filepath.Join(root, "lib/apk/db/installed")
					}
					raw, err := os.ReadFile(path) // #nosec G304 -- exact test-owned custody leaf
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(path, path+".old"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, raw, 0600); err != nil { // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
						t.Fatal(err)
					}
				case "payload":
					freshAPKFixtureWrite(t, root, nativeActivationCorePath, []byte("changed core\n"), 0750)
				case "alias":
					freshAPKFixtureWrite(t, root, apkLauncherPaths[0], []byte("administrator change\n"), 0755)
				case "journal-member":
					journals, err := filepath.Glob(filepath.Join(root, apkLauncherLifecycleRoot, "fresh-*"))
					if err != nil || len(journals) != 1 {
						t.Fatal(journals, err)
					}
					if err := os.WriteFile(filepath.Join(journals[0], "unexpected.json"), []byte("{}\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			})
			if err == nil || mutation == "callback" && !errors.Is(err, want) {
				t.Fatal("callback refusal or custody drift was lost", err)
			}
			if _, err := os.Lstat(filepath.Join(root, apkLauncherLifecycleRoot, "pending.json")); err != nil {
				t.Fatal("failure lost pending debt", err)
			}
			store, err := openAPKLauncherLifecycleStore(t.Context(), root, false)
			if err != nil {
				t.Fatal("failure leaked fresh custody lock", err)
			}
			if err := store.close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFreshAPKConfigurationFailureCannotBeCompletedByNativeCommit(t *testing.T) {
	root := freshAPKFixture(t, true)
	want := errors.New("configuration rejected")
	if err := stageFreshAPKLaunchersWithConfigurationAt(t.Context(), root, func() error { return want }); !errors.Is(err, want) {
		t.Fatal(err)
	}
	freshAPKFixtureCommit(t, root, false)
	if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err == nil {
		t.Fatal("native commit manufactured configuration success")
	}
	if _, err := os.Lstat(filepath.Join(root, apkLauncherLifecycleRoot, "pending.json")); err != nil {
		t.Fatal("failed configuration lost pending debt", err)
	}
	if _, err := os.Lstat(filepath.Join(root, apkLauncherPaths[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed configuration created launcher", err)
	}
}

func TestFreshAPKConfigurationCompletionRequiresExactSuccessfulReceipt(t *testing.T) {
	for _, mutation := range []string{"missing", "malformed", "wrong-intent", "wrong-action", "restored-pending"} {
		t.Run(mutation, func(t *testing.T) {
			root := freshAPKFixture(t, true)
			if err := stageFreshAPKLaunchersWithConfigurationAt(t.Context(), root, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			journals, err := filepath.Glob(filepath.Join(root, apkLauncherLifecycleRoot, "fresh-*"))
			if err != nil || len(journals) != 1 {
				t.Fatal(journals, err)
			}
			path := filepath.Join(journals[0], "configuration-staged.json")
			raw, err := os.ReadFile(path) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			if err != nil {
				t.Fatal(err)
			} // #nosec G304 -- exact test-owned receipt
			switch mutation {
			case "missing":
				err = os.Remove(path)
			case "malformed":
				err = os.WriteFile(path, []byte("{}\n"), 0600)
			case "wrong-intent":
				digest := strings.TrimPrefix(filepath.Base(journals[0]), "fresh-")
				err = os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), digest, strings.Repeat("f", 64))), 0600) // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			case "wrong-action":
				err = os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), "validated-inactive-configuration-only", "different-action")), 0600) // #nosec G703 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
			case "restored-pending":
				err = os.Link(path, path+".pending")
			}
			if err != nil {
				t.Fatal(err)
			}
			freshAPKFixtureCommit(t, root, false)
			if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err == nil {
				t.Fatal("incomplete or foreign configuration receipt admitted completion")
			}
			if _, err := os.Lstat(filepath.Join(root, apkLauncherLifecycleRoot, "pending.json")); err != nil {
				t.Fatal("refusal lost fresh debt", err)
			}
		})
	}
}

func TestFreshAPKConfigurationPublicationFailureRemainsDebtAfterNativeCommit(t *testing.T) {
	for _, failure := range []string{"write", "file-sync", "file-close", "pending-directory-sync", "link", "positive-directory-sync", "unlink"} {
		t.Run(failure, func(t *testing.T) {
			root := freshAPKFixture(t, true)
			ops := apkRecoveryClosureDefaultIO()
			base := ops
			syncs := 0
			ops.write = func(f *os.File, b []byte) (int, error) {
				if failure == "write" {
					n, err := f.Write(b)
					return n, errors.Join(err, syscall.EIO)
				}
				return base.write(f, b)
			}
			ops.syncFile = func(f *os.File) error {
				if failure == "file-sync" {
					return syscall.EIO
				}
				return base.syncFile(f)
			}
			ops.closeFile = func(f *os.File) error {
				err := base.closeFile(f)
				if failure == "file-close" {
					return errors.Join(err, syscall.EIO)
				}
				return err
			}
			ops.syncDirectory = func(d *pinnedServiceDirectory) error {
				syncs++
				if syncs == 1 && failure == "pending-directory-sync" || syncs == 2 && failure == "positive-directory-sync" {
					return syscall.EIO
				}
				return base.syncDirectory(d)
			}
			ops.link = func(a int, b string, c int, d string, e int) error {
				if failure == "link" {
					return syscall.EIO
				}
				return base.link(a, b, c, d, e)
			}
			ops.unlink = func(a int, b string, c int) error {
				if failure == "unlink" {
					return syscall.EIO
				}
				return base.unlink(a, b, c)
			}
			calls := 0
			if err := stageFreshAPKLaunchersWithConfigurationUsingAt(t.Context(), root, func() error { calls++; return nil }, ops); !errors.Is(err, syscall.EIO) || calls != 1 {
				t.Fatal("publication failure was lost", calls, err)
			}
			freshAPKFixtureCommit(t, root, false)
			if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err == nil {
				t.Fatal("failed receipt publication became completion")
			}
			if _, err := os.Lstat(filepath.Join(root, apkLauncherLifecycleRoot, "pending.json")); err != nil {
				t.Fatal("publication refusal lost debt", err)
			}
		})
	}
}

func TestFreshAPKConfigurationRequiredLineageSurvivesRemovalAndReinstall(t *testing.T) {
	for _, mutation := range []string{"none", "missing-ancestor", "corrupt-ancestor", "missing-current"} {
		t.Run(mutation, func(t *testing.T) {
			root := freshAPKFixture(t, true)
			databasePath := filepath.Join(root, "lib/apk/db/installed")
			absentDatabase, err := os.ReadFile(databasePath) // #nosec G304 -- exact test-owned native database
			if err != nil {
				t.Fatal(err)
			}
			var firstJournal string
			for generation := 0; generation < 2; generation++ {
				if err := stageFreshAPKLaunchersWithConfigurationAt(t.Context(), root, func() error { return nil }); err != nil {
					t.Fatal("configuration-required fresh staging", generation, err)
				}
				freshAPKFixtureCommit(t, root, false)
				if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err != nil {
					t.Fatal("configuration-required completion", generation, err)
				}
				raw, err := os.ReadFile(filepath.Join(root, apkLauncherLifecycleRoot, "current.json")) // #nosec G304 -- exact test-owned lineage
				var current apkLauncherLifecycleReference
				if err != nil || decodeAPKTransitionJSON(raw, &current) != nil {
					t.Fatal("current lineage", err)
				}
				journal := filepath.Join(root, apkLauncherLifecycleRoot, "fresh-"+current.PlanSHA256)
				if generation == 0 {
					firstJournal = journal
				}
				freshAPKFixtureBarrier(t, root)
				if mutation == "missing-current" && generation == 1 {
					if err := os.Remove(filepath.Join(journal, "configuration-staged.json")); err != nil {
						t.Fatal(err)
					}
					if err := retireAPKLaunchersForRemovalAt(t.Context(), root); err == nil {
						t.Fatal("launcher removal ignored missing required configuration proof")
					}
					if _, err := os.Lstat(filepath.Join(root, apkLauncherPaths[0])); err != nil {
						t.Fatal("refused removal changed launcher", err)
					}
					return
				}
				if err := retireAPKLaunchersForRemovalAt(t.Context(), root); err != nil {
					t.Fatal("configuration-required launcher retirement", generation, err)
				}
				if err := os.Remove(filepath.Join(root, RemovalTombstonePath)); err != nil {
					t.Fatal(err)
				}
				freshAPKFixtureWrite(t, root, "lib/apk/db/installed", absentDatabase, 0644)
			}
			proof := filepath.Join(firstJournal, "configuration-staged.json")
			switch mutation {
			case "missing-ancestor":
				if err := os.Remove(proof); err != nil {
					t.Fatal(err)
				}
			case "corrupt-ancestor":
				if err := os.WriteFile(proof, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			err = stageFreshAPKLaunchersWithConfigurationAt(t.Context(), root, func() error { calls++; return nil })
			if mutation != "none" {
				if err == nil || calls != 0 {
					t.Fatal("ancestor configuration debt reached a later fresh callback", calls, err)
				}
				return
			}
			if err != nil || calls != 1 {
				t.Fatal("valid configuration-required ancestor lineage refused", calls, err)
			}
			freshAPKFixtureCommit(t, root, false)
			if err := completeFreshAPKLaunchersAt(t.Context(), root, nil); err != nil {
				t.Fatal("later exact lineage completion", err)
			}
		})
	}
}
