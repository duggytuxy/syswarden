//go:build linux && amd64

package system

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func sharedAPKProvisionFixture(t *testing.T) string {
	t.Helper()
	root := freshAPKFixture(t, true)
	if err := os.Remove(filepath.Join(root, apkRecoveryHookInstalledPath)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, apkTransitionGateDirectory)); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureWrite(t, root, "lib/apk/db/lock", nil, 0600)
	return root
}

func TestAPKManagedParentCreation(original *testing.T) {
	for _, state := range []string{"empty", "shared", "after-use", "foreign-owner", "dangling-link", "competing-parent", "unrecorded-private-stage", "interrupted-stage", "interrupted-publication", "interrupted-withdrawal", "journaled-admin-addition"} {
		original.Run(state, func(t *testing.T) {
			previous := Version
			Version = "v5.00.1"
			t.Cleanup(func() { Version = previous })
			host := sharedAPKProvisionFixture(t)
			freshAPKFixtureWrite(t, host, apkRecoveryHookSourcePath, []byte(apkRecoveryHookSource), 0755)
			parent := filepath.Join(host, apkTransitionGateDirectory)
			if state == "foreign-owner" {
				freshAPKFixtureWrite(t, host, "lib/apk/db/installed", []byte("P:administrator-package\nV:1.0-r0\nA:x86_64\nF:etc/apk/commit_hooks.d\n\n"), 0644)
			}
			if state == "dangling-link" {
				if err := os.Symlink("administrator-target", parent); err != nil {
					t.Fatal(err)
				}
			}
			origin, err := captureManagedHookOriginAt(t.Context(), host)
			if state == "foreign-owner" || state == "dangling-link" {
				if err == nil {
					t.Fatal("accepted ambiguous missing directory")
				}
				return
			}
			if err != nil || !origin.Absent {
				t.Fatal("missing parent was not observed", err)
			}
			if err := stageManagedAPKFixture(t.Context(), host); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(parent); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("staging created the shared directory")
			}
			if err := completeManagedAPKFixture(t, host, nil); err == nil {
				t.Fatal("created parent before native commit")
			}
			freshAPKFixtureCommit(t, host, true)
			if state == "unrecorded-private-stage" {
				base := filepath.Join(host, apkLauncherLifecycleRoot)
				pending := freshAPKAtomicRead(t, filepath.Join(base, "pending.json"))
				var ref apkLauncherLifecycleReference
				if err := decodeAPKTransitionJSON(pending, &ref); err != nil {
					t.Fatal(err)
				}
				journal := filepath.Join(base, "fresh-"+ref.PlanSHA256)
				stage := filepath.Join(journal, apkParentStage)
				if err := os.Mkdir(stage, 0700); err != nil {
					t.Fatal(err)
				}
				freshAPKFixtureWrite(t, stage, "independent", []byte("preserve"), 0600)
				before, err := os.Stat(stage)
				if err != nil {
					t.Fatal(err)
				}
				if err := completeManagedAPKFixture(t, host, nil); err == nil {
					t.Fatal("unrecorded private directory was adopted")
				}
				after, err := os.Stat(stage)
				if err != nil || !os.SameFile(before, after) || string(freshAPKAtomicRead(t, filepath.Join(stage, "independent"))) != "preserve" {
					t.Fatal("unrecorded private stage or independent content changed", err)
				}
				if !bytes.Equal(pending, freshAPKAtomicRead(t, filepath.Join(base, "pending.json"))) {
					t.Fatal("incomplete transaction lost its pending intent")
				}
				for _, path := range []string{parent, filepath.Join(journal, apkParentCreated)} {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("unrecorded stage granted publication or creation authority", err)
					}
				}
				return
			}
			if state == "competing-parent" {
				freshAPKFixtureWrite(t, host, apkTransitionGateDirectory+"/admin", []byte("preserve"), 0755)
				if err := completeManagedAPKFixture(t, host, nil); err == nil {
					t.Fatal("adopted a competing administrator directory")
				}
				if string(freshAPKAtomicRead(t, filepath.Join(parent, "admin"))) != "preserve" {
					t.Fatal("administrator data changed")
				}
				return
			}
			if state == "interrupted-stage" || state == "interrupted-publication" {
				phase := "before-managed-parent-publication"
				if state == "interrupted-publication" {
					phase = "after-managed-parent-publication"
				}
				stop := errors.New("controlled stop")
				if err := completeManagedAPKFixture(t, host, func(at string) error {
					if at == phase {
						return stop
					}
					return nil
				}); !errors.Is(err, stop) {
					t.Fatal(err)
				}
			}
			if err := completeManagedAPKFixture(t, host, nil); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(parent)
			if err != nil {
				t.Fatal(err)
			}
			if state == "shared" || state == "after-use" {
				freshAPKFixtureWrite(t, host, apkTransitionGateDirectory+"/admin", []byte("preserve"), 0755)
				if state == "after-use" {
					if err := os.Remove(filepath.Join(parent, "admin")); err != nil {
						t.Fatal(err)
					}
				}
			}
			freshAPKFixtureBarrier(t, host)
			if state == "interrupted-withdrawal" || state == "journaled-admin-addition" {
				h, err := inspectManagedAPKFixture(t.Context(), host)
				if err != nil {
					t.Fatal(err)
				}
				stop := errors.New("controlled stop")
				h.store.fault = func(at string) error {
					if at == "after-managed-parent-retirement" {
						return stop
					}
					return nil
				}
				journalPath := h.journal.file.Name()
				if err := errors.Join(h.retire(), h.close()); !errors.Is(err, stop) {
					t.Fatal(err)
				}
				if state == "journaled-admin-addition" {
					freshAPKFixtureWrite(t, journalPath, apkParentRetired+"/admin", []byte("preserve"), 0755)
				}
			}
			if err := retireManagedAPKFixture(t.Context(), host); err != nil {
				t.Fatal(err)
			}
			after, err := os.Stat(parent)
			if state == "shared" || state == "after-use" || state == "journaled-admin-addition" {
				if err != nil || !os.SameFile(before, after) {
					t.Fatal("shared original directory changed", err)
				}
				if (state == "shared" || state == "journaled-admin-addition") && string(freshAPKAtomicRead(t, filepath.Join(parent, "admin"))) != "preserve" {
					t.Fatal("administrator file changed")
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("empty product-created directory remains active", err)
			}
		})
	}
}

func TestAPKLegacyFreshToManagedRequiresOriginalTerminalAndAbsentHook(t *testing.T) {
	oldVersion := Version
	Version = "v5.00.1"
	t.Cleanup(func() { Version = oldVersion })
	host := freshAPKAtomicInstalled(t, true)
	freshAPKFixtureWrite(t, host, "lib/apk/db/lock", nil, 0600)
	old, oldPath := freshAPKAtomicReference(t, host)
	oldJournal := filepath.Join(filepath.Dir(oldPath), "fresh-"+old.PlanSHA256)
	if err := preflightAPKManagedPredecessor(t.Context(), host); err == nil {
		t.Fatal("advanced an installed historical generation")
	}
	freshAPKFixtureBarrier(t, host)
	if err := retireAPKLaunchersForRemovalAt(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	oldTerminal := freshAPKAtomicRead(t, filepath.Join(oldJournal, "terminal.json"))
	if err := preflightAPKManagedPredecessor(t.Context(), host); err == nil {
		t.Fatal("accepted a predecessor still registered to apk")
	}
	freshAPKAtomicForgetNative(t, host)
	if err := preflightAPKManagedPredecessor(t.Context(), host); err == nil {
		t.Fatal("adopted a public historical hook")
	}
	if err := os.Remove(filepath.Join(host, apkRecoveryHookInstalledPath)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(host, apkTransitionGateDirectory)); err != nil {
		t.Fatal(err)
	}
	if err := preflightAPKManagedPredecessor(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureWrite(t, host, apkRecoveryHookSourcePath, []byte(apkRecoveryHookSource), 0755)
	if err := stageManagedAPKFixture(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureCommit(t, host, true)
	if err := completeManagedAPKFixture(t, host, nil); err != nil {
		t.Fatal(err)
	}
	freshAPKFixtureWrite(t, host, apkTransitionGateDirectory+"/mine", []byte("administrator fixture"), 0755)
	before, err := os.Stat(filepath.Join(host, apkTransitionGateDirectory))
	if err != nil {
		t.Fatal(err)
	}
	updated, _ := freshAPKAtomicReference(t, host)
	if updated == old || !bytes.Equal(oldTerminal, freshAPKAtomicRead(t, filepath.Join(oldJournal, "terminal.json"))) {
		t.Fatal("historical lineage was rewritten or reused")
	}
	if err := retireManagedAPKFixture(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(filepath.Join(host, apkTransitionGateDirectory))
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("withdrawal lost the shared directory", err)
	}
	if !bytes.Equal(freshAPKAtomicRead(t, filepath.Join(host, apkTransitionGateDirectory, "mine")), []byte("administrator fixture")) {
		t.Fatal("withdrawal changed the independent hook")
	}
}
