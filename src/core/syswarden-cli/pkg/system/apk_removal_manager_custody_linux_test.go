//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The APK database, OpenRC engine and mutex directories use the same
// registration and permissions in all three manager custody fixtures.
func installAPKManagerFixture(t *testing.T, host string) {
	t.Helper()
	if err := mkdirAllSystemTestAt(host, "lib/apk/db", 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeSystemTestFileAt(host, "lib/apk/db/installed", nil, 0644); err != nil {
		t.Fatal(err)
	}
	openRCPolicyEngineFixture(t, nativeOpenRCObserver{host, systemTestUID(t), systemTestGID(t)})
	if err := mkdirAllSystemTestAt(host, openRCWireGuardMutexDirectory, 0755); err != nil {
		t.Fatal(err)
	}
}

// Synthetic signed-release and engine fixtures exercise actual local flocks.
// They are neither native OpenRC acceptance nor independent consumer custody.
func apkManagerCustodyFixture(t *testing.T) (string, apkRemovalKeeperJournalRecord, *apkRemovalDormantServices, *apkRemovalHostEvidence) {
	t.Helper()
	host, record, _, original, _ := apkDormantServicesFixture(t, "syswarden-base", func(host string) {
		installAPKManagerFixture(t, host)
	})
	witness, record := apkDormantServicesCapture(t, host, record, original)
	return host, record, witness, original
}

func TestAPKRemovalManagerCustodyProjectsOnlyLiveExactMutexes(t *testing.T) {
	host, record, witness, original := apkManagerCustodyFixture(t)
	before, err := apkExecutionJSON(witness)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := acquireAPKRemovalManagerCustody(t.Context(), host, record, witness, original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := owner.Close(); err != nil {
			t.Error(err)
		}
	})
	view := owner.Record()
	if view.Schema != apkRemovalManagerCustodySchema || len(view.Mutexes) != 2 || !view.CleanupRequired || view.ConsumerExclusion || view.RecoveryAuthorized || view.RestoredOriginalAbsence {
		t.Fatal("incorrect custody scope", view)
	}
	for _, mutex := range view.Mutexes {
		other, err := openSystemTestFileAt(host, mutex.Path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatal("independent description acquired the manager mutex", err)
		}
		if err := other.Close(); err != nil {
			t.Fatal(err)
		}
		if mutex.Original.Kind != "absent" || mutex.Held.Inode == 0 || !validSHA256(mutex.FDInfoSHA256) {
			t.Fatal("mutex did not bind original absence and live inode", mutex)
		}
	}
	if err := owner.Revalidate(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, err := apkExecutionJSON(witness)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("projection rewrote original evidence", err)
	}
	if _, err := captureAPKRemovalDormantServicesOnce(t.Context(), host, record, original); err == nil {
		t.Fatal("ordinary observer silently accepted projected mutex names")
	}
	view.Mutexes[0].Path = "forged-copy"
	if owner.Record().Mutexes[0].Path == view.Mutexes[0].Path {
		t.Fatal("record copy modified live owner")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Revalidate(t.Context()); err == nil {
		t.Fatal("closed owner retained authority")
	}
	for _, mutex := range owner.Record().Mutexes {
		info, err := os.Lstat(filepath.Join(host, mutex.Path))
		if err != nil || apkRemovalHostIdentity(info) != mutex.Held {
			t.Fatal("release removed or changed retained cleanup debt", err)
		}
		other, err := openSystemTestFileAt(host, mutex.Path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal("release retained kernel exclusion", err)
		}
		if err := other.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !owner.Record().CleanupRequired || owner.Record().RestoredOriginalAbsence {
		t.Fatal("release erased explicit cleanup debt")
	}
}

func TestAPKRemovalManagerCustodyRejectsChangedLiveAuthority(t *testing.T) {
	for _, change := range []string{"replace", "content", "mode", "hardlink", "parent", "extra-member", "engine", "definition", "runlevel", "unlock", "downgrade", "descriptor", "cancel"} {
		t.Run(change, func(t *testing.T) {
			host, record, witness, original := apkManagerCustodyFixture(t)
			owner, err := acquireAPKRemovalManagerCustody(t.Context(), host, record, witness, original)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = owner.Close() })
			mutexPath := owner.mutexes[0].view.Path
			name := filepath.Join(host, mutexPath)
			ctx := t.Context()
			switch change {
			case "replace":
				err = os.Rename(name, name+".original")
				if err == nil {
					err = os.WriteFile(name, []byte("administrator replacement\n"), 0600)
				}
			case "content":
				err = os.WriteFile(name, []byte("administrator content\n"), 0600)
			case "mode":
				err = chmodSystemTestPathAt(host, mutexPath, 0640)
			case "hardlink":
				err = os.Link(name, name+".other")
			case "parent":
				err = os.Rename(filepath.Dir(name), filepath.Dir(name)+".original")
				if err == nil {
					err = mkdirSystemTestAt(host, systemFixtureRelative(t, host, filepath.Dir(name)), 0755)
				}
				if err == nil {
					err = os.WriteFile(name, []byte("administrator parent replacement\n"), 0600)
				}
			case "extra-member":
				err = os.WriteFile(filepath.Join(filepath.Dir(name), "administrator-mutex"), nil, 0600)
			case "engine":
				err = writeSystemTestFileAt(host, "sbin/openrc-run", []byte("administrator engine\n"), 0755)
			case "definition":
				err = writeSystemTestFileAt(host, "etc/init.d/syswarden-core", []byte("administrator definition\n"), 0755)
			case "runlevel":
				link := filepath.Join(host, "etc/runlevels/default/syswarden-core")
				err = os.Remove(link)
				if err == nil {
					err = os.Symlink("/etc/init.d/syswarden-core", link)
				}
			case "unlock":
				err = unix.Flock(int(owner.mutexes[0].file.Fd()), unix.LOCK_UN)
			case "downgrade":
				err = unix.Flock(int(owner.mutexes[0].file.Fd()), unix.LOCK_SH|unix.LOCK_NB)
			case "descriptor":
				other, openErr := openSystemTestFileAt(host, mutexPath, os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
				if openErr != nil {
					t.Fatal(openErr)
				}
				err = unix.Dup3(int(other.Fd()), int(owner.mutexes[0].file.Fd()), unix.O_CLOEXEC)
				err = errors.Join(err, other.Close())
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := readSystemTestFileAt(host, mutexPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := owner.Revalidate(ctx); err == nil {
				t.Fatal("changed manager authority accepted")
			}
			if err := owner.Revalidate(t.Context()); err == nil {
				t.Fatal("failed owner regained authority")
			}
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			after, err := readSystemTestFileAt(host, mutexPath)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("release changed ambiguous administrator evidence", err)
			}
		})
	}
}

func TestAPKRemovalManagerCustodyRejectsLegacyAndExistingNames(t *testing.T) {
	for _, change := range []string{"v4", "witness", "existing-first", "existing-second", "foreign-parent"} {
		t.Run(change, func(t *testing.T) {
			host, record, witness, original := apkManagerCustodyFixture(t)
			name := filepath.Join(host, openRCWireGuardMutexDirectory, "syswarden-core")
			switch change {
			case "v4":
				record.Schema = apkRemovalKeeperReleaseJournalSchema
			case "witness":
				witness.Inputs[0].ContentSHA256 = apkTransitionDigest([]byte("changed"))
			case "existing-second":
				name = filepath.Join(host, openRCWireGuardMutexDirectory, "syswarden-firewall")
			case "foreign-parent":
				if err := chmodSystemTestPathAt(host, systemFixtureRelative(t, host, filepath.Dir(name)), 0777); err != nil {
					t.Fatal(err)
				}
			}
			if change == "existing-first" || change == "existing-second" {
				if err := os.WriteFile(name, []byte("retained administrator entry\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, beforeErr := readSystemTestFileAt(host, systemFixtureRelative(t, host, name))
			owner, err := acquireAPKRemovalManagerCustody(t.Context(), host, record, witness, original)
			if err == nil {
				_ = owner.Close()
				t.Fatal("invalid prospective manager custody accepted")
			}
			if owner != nil {
				if err := owner.Close(); err != nil {
					t.Fatal(err)
				}
			}
			after, afterErr := readSystemTestFileAt(host, systemFixtureRelative(t, host, name))
			if !reflect.DeepEqual(before, after) || errors.Is(beforeErr, os.ErrNotExist) != errors.Is(afterErr, os.ErrNotExist) {
				t.Fatal("refusal changed existing name", beforeErr, afterErr)
			}
		})
	}
}

// These controls authenticate an actual local manager descriptor. The copied
// bytes are deliberate counterfactual evidence, not a mounted procfs fixture.
func TestAPKRemovalManagerCustodyAuthenticatesCurrentKernelProof(t *testing.T) {
	host, record, witness, original := apkManagerCustodyFixture(t)
	owner, err := acquireAPKRemovalManagerCustody(t.Context(), host, record, witness, original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	entry := owner.mutexes[0]
	raw, err := readAPKRemovalProducerStoreLock(t.Context(), entry.file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseAPKRemovalDescriptorFlock(raw, owner.record.Process.PID, entry.view.Held.Inode, entry.view.MountID); err != nil {
		t.Fatal("actual authenticated manager lock proof refused", err)
	}
	proof, err := owner.checkMutex(t.Context(), 0)
	if err != nil || proof != apkTransitionDigest(raw) || proof != entry.view.FDInfoSHA256 {
		t.Fatal("manager proof differs from authenticated original descriptor", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if proof, err := owner.checkMutex(ctx, 0); err == nil || proof != "" {
		t.Fatal("cancelled manager proof returned kernel authority", err)
	}
	contender, err := openSystemTestFileAt(host, entry.view.Path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer contender.Close()
	if err := unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("cancelled observation released the actual manager lock", err)
	}
	if err := unix.Flock(int(entry.file.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if _, err := parseAPKRemovalDescriptorFlock(raw, owner.record.Process.PID, entry.view.Held.Inode, entry.view.MountID); err != nil {
		t.Fatal("saved counterfactual proof should remain parseable", err)
	}
	if proof, err := owner.checkMutex(t.Context(), 0); err == nil || proof != "" {
		t.Fatal("old proof replaced current unlocked kernel state", err)
	}
	if err := owner.Revalidate(t.Context()); err == nil {
		t.Fatal("unlocked manager remained usable")
	}
}

func TestAPKRemovalManagerCustodyRejectsCopiedKernelProof(t *testing.T) {
	host, record, witness, original := apkManagerCustodyFixture(t)
	owner, err := acquireAPKRemovalManagerCustody(t.Context(), host, record, witness, original)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	entry := owner.mutexes[0]
	raw, err := readAPKRemovalProducerStoreLock(t.Context(), entry.file)
	if err != nil {
		t.Fatal(err)
	}
	name := strconv.FormatUint(uint64(entry.file.Fd()), 10)
	fakePath := t.TempDir()
	if err := os.Mkdir(filepath.Join(fakePath, "fdinfo"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakePath, "fdinfo", name), raw, 0400); err != nil {
		t.Fatal(err)
	}
	fake, err := os.OpenRoot(fakePath)
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	copied, err := readBoundedFirewallRemovalProcFile(fake, "fdinfo/"+name, 4096)
	if err != nil || !bytes.Equal(copied, raw) {
		t.Fatal("control did not reproduce the old content-only read", err)
	}
	if _, err := parseAPKRemovalDescriptorFlock(copied, owner.record.Process.PID, entry.view.Held.Inode, entry.view.MountID); err != nil {
		t.Fatal("counterfactual copied proof should pass unchanged content parsing", err)
	}
	root, err := fake.OpenRoot("fdinfo")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	parent, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	leaf, err := root.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer leaf.Close()
	info, err := leaf.Stat()
	if err != nil {
		t.Fatal(err)
	}
	mount, err := openRCWireGuardMutexMount(parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAPKRemovalProducerProcEntry(t.Context(), root, parent, leaf, name, info, mount, false); err == nil || !strings.Contains(err.Error(), "not kernel procfs") {
		t.Fatal("ordinary copied leaf supplied kernel provenance", err)
	}
	info, err = parent.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAPKRemovalProducerProcEntry(t.Context(), root, parent, parent, ".", info, mount, true); err == nil || !strings.Contains(err.Error(), "not kernel procfs") {
		t.Fatal("ordinary copied parent supplied kernel provenance", err)
	}
	if err := owner.Revalidate(t.Context()); err != nil {
		t.Fatal("counterfactual reads changed the genuine owner", err)
	}
}
