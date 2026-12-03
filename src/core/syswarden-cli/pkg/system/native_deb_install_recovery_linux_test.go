//go:build linux

package system

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func writeDEBInstallTestPhases(t *testing.T, dir *pinnedServiceDirectory, i debInstallIntent, manager apkNativeProcess, member debInstallObject) (debInstallPhase, string) {
	t.Helper()
	raw, err := apkExecutionJSON(i)
	if err != nil {
		t.Fatal(err)
	}
	intent := apkTransitionDigest(raw)
	if err := nativeUpdateWrite(dir, "intent.json", i); err != nil {
		t.Fatal(err)
	}
	pre := debInstallPhase{Intent: intent, Manager: manager, Shell: apkNativeProcess{ParentPID: manager.PID}}
	if err := nativeUpdateWrite(dir, "preinst.json", pre); err != nil {
		t.Fatal(err)
	}
	before, err := apkExecutionJSON(pre)
	if err != nil {
		t.Fatal(err)
	}
	post := debInstallPhase{Intent: intent, Manager: manager, Shell: apkNativeProcess{ParentPID: manager.PID}, Preinstall: apkTransitionDigest(before), Objects: map[string]debInstallObject{"member": member}}
	if err := nativeUpdateWrite(dir, "postinst.json", post); err != nil {
		t.Fatal(err)
	}
	after, err := apkExecutionJSON(post)
	if err != nil {
		t.Fatal(err)
	}
	return pre, apkTransitionDigest(after)
}

func TestDEBFreshInstallRecoveryRequiresOriginalSuccessfulExit(t *testing.T) {
	const boot = "aaaaaaaa-1111-2222-3333-444444444444"
	const next = "bbbbbbbb-1111-2222-3333-444444444444"
	dir, err := openExistingPinnedServiceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	i := debInstallIntent{Schema: debInstallOriginSchema, Package: "syswarden-base", Boot: boot,
		Coordinator: apkNativeProcess{PID: 100}, Archive: debInstallArchive{Version: "v5.00.1", Manifest: apkTransitionDigest([]byte("manifest")), Artifact: updateArtifact{SHA256: apkTransitionDigest([]byte("archive"))}}}
	manager := apkNativeProcess{PID: 123, ParentPID: 100, Start: 456}
	pre, postHash := writeDEBInstallTestPhases(t, dir, i, manager, debInstallObject{})
	intent := pre.Intent
	check := func(debInstallPhase, debInstallPhase) error { return nil }
	absent := func() {
		t.Helper()
		if _, err := dir.root.Lstat("closed.json"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected closure", err)
		}
	}
	if _, _, err := finishDEBInstallRecovery(dir, i, next, "", check); err == nil {
		t.Fatal("missing native success was inferred")
	}
	absent()
	result, err := debInstallSuccessfulExit(i, pre, postHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAPKHookDirectoryRecord(dir, debInstallExitName, result); err != nil {
		t.Fatal(err)
	}
	if _, _, err := finishDEBInstallRecovery(dir, i, boot, "", check); err == nil {
		t.Fatal("same boot was accepted")
	}
	plan, approval, err := finishDEBInstallRecovery(dir, i, next, "", check)
	if err != nil || plan.Archive != i.Archive.Artifact.SHA256 || plan.OriginalBoot != boot || plan.RecoveryBoot != next || !validSHA256(approval) {
		t.Fatal(plan, approval, err)
	}
	absent()
	if _, _, err := finishDEBInstallRecovery(dir, i, next, intent, check); err == nil {
		t.Fatal("different approval succeeded")
	}
	if _, _, err := finishDEBInstallRecovery(dir, i, next, approval, func(debInstallPhase, debInstallPhase) error { return errors.New("installed package changed") }); err == nil {
		t.Fatal("changed installation succeeded")
	}
	absent()
	if _, _, err := finishDEBInstallRecovery(dir, i, next, approval, check); err != nil {
		t.Fatal(err)
	}
	var closed debInstallClosed
	if _, err := nativeUpdateRead(dir, "closed.json", &closed); err != nil || closed.ManagerPID != manager.PID || closed.RecoveryApproval != approval {
		t.Fatal(closed, err)
	}
	if err := validateDEBInstallClosure(dir, i, pre, postHash, closed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := finishDEBInstallRecovery(dir, i, next, approval, check); err == nil {
		t.Fatal("completed approval was reused")
	}
	closed.RecoveryApproval = intent
	if err := validateDEBInstallClosure(dir, i, pre, postHash, closed); err == nil {
		t.Fatal("changed approval accepted by reader")
	}
}

func TestDEBFreshInstallRecoveryKeepsLegacyClosureSeparate(t *testing.T) {
	i := debInstallIntent{Schema: debInstallLegacySchema}
	if err := validateDEBInstallClosure(nil, i, debInstallPhase{}, "", debInstallClosed{}); err != nil {
		t.Fatal(err)
	}
	if err := validateDEBInstallClosure(nil, i, debInstallPhase{}, "", debInstallClosed{ExitSHA256: apkTransitionDigest([]byte("new"))}); err == nil {
		t.Fatal("legacy closure accepted a new exit field")
	}
}

func TestDEBInstallVerifiesDurableIntentBeforeDispatch(t *testing.T) {
	for _, state := range []string{"published", "open-failed", "sync-failed", "occupied", "oversize"} {
		t.Run(state, func(t *testing.T) {
			dir, err := openExistingPinnedServiceDirectory(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			if err := dir.root.WriteFile("retained", []byte("previous evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			intent := debInstallIntent{Schema: debInstallOriginSchema, Package: "syswarden-base", Shared: map[string]debInstallObject{}}
			for n := range 150 {
				intent.Shared["usr/share/fixture/"+strconv.Itoa(n)] = debInstallObject{AttributesSHA256: strings.Repeat("a", 64)}
			}
			if state == "oversize" {
				intent.Shared["oversize"] = debInstallObject{AttributesSHA256: strings.Repeat("a", maxNativeUpdateRecordBytes)}
			}
			raw, err := apkExecutionJSON(intent)
			if err != nil || len(raw) <= 16384 {
				t.Fatal("test must exercise the shared-directory inventory beyond the small exit record limit", err)
			}
			pinned := *dir
			switch state {
			case "open-failed":
				pinned.fd = -1
			case "sync-failed":
				// O_PATH permits descriptor-relative opening and linking, but cannot be synced.
				fd, err := unix.Openat(dir.fd, ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := unix.Close(fd); err != nil {
						t.Error(err)
					}
				})
				pinned.fd = fd
			case "occupied":
				if err := nativeUpdateWrite(dir, "intent.json", intent); err != nil {
					t.Fatal(err)
				}
			}
			called := false
			err = dispatchDEBInstallWithIntent(&pinned, intent, func() error {
				called = true
				var observed debInstallIntent
				record, err := nativeUpdateRead(dir, "intent.json", &observed)
				if err != nil || !bytes.Equal(raw, record) || len(observed.Shared) != len(intent.Shared) {
					t.Fatal("dispatch preceded canonical readable installation intent", err)
				}
				return nil
			})
			if called != (state == "published") || (err == nil) != called {
				t.Fatalf("unexpected dispatch or publication result: called=%t err=%v", called, err)
			}
			if state == "occupied" && !errors.Is(err, os.ErrExist) {
				t.Fatal("adopted an already published identical intent", err)
			}
			observed, err := dir.root.ReadFile("intent.json")
			if state == "open-failed" || state == "oversize" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("failed publication left a named intent", err)
				}
			} else if err != nil || !bytes.Equal(raw, observed) {
				t.Fatal("original published evidence was lost", err)
			}
			preserved, err := dir.root.ReadFile("retained")
			if err != nil || string(preserved) != "previous evidence" {
				t.Fatal("preflight changed prior evidence", err)
			}
			for _, name := range []string{debInstallExitName, "closed.json"} {
				if _, err := dir.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("preflight manufactured native success", err)
				}
			}
		})
	}
}

func TestDEBInstallSuccessfulExitSurvivesOccupiedBackend(t *testing.T) {
	for _, state := range []string{"original", "replaced", "existing-exit", "failed-child", "wrong-child", "replaced-journal"} {
		t.Run(state, func(t *testing.T) {
			const boot = "aaaaaaaa-1111-2222-3333-444444444444"
			const next = "bbbbbbbb-1111-2222-3333-444444444444"
			host := t.TempDir()
			root := managedAPKFixtureRoot(t, host)
			for _, name := range []string{"db", "journal"} {
				if err := root.Mkdir(name, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := root.WriteFile("db/lock", nil, 0600); err != nil {
				t.Fatal(err)
			}
			db := openTestDEBFinishBackend(t, filepath.Join(host, "db"))
			foreign, err := root.OpenFile("db/lock", os.O_RDWR|unix.O_NOFOLLOW, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := foreign.Close(); err != nil {
					t.Error(err)
				}
			})
			lock := unix.Flock_t{Type: unix.F_WRLCK}
			if err := unix.FcntlFlock(foreign.Fd(), unix.F_SETLK, &lock); err != nil {
				t.Fatal(err)
			}
			journalPath := filepath.Join(host, "journal")
			dir, err := openExistingPinnedServiceDirectory(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.close()
			if err := root.WriteFile("member", []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			observe := func() (debInstallObject, error) {
				f, err := debFinishNamedFile(filepath.Join(host, "member"), 0600, 64)
				return debInstallObject{Generation: f.Generation, Bytes: f.Bytes, SHA256: f.SHA256}, err
			}
			member, err := observe()
			if err != nil {
				t.Fatal(err)
			}
			child := exec.CommandContext(t.Context(), "/bin/true")
			if state == "failed-child" {
				child = exec.CommandContext(t.Context(), "/bin/false")
			}
			err = child.Run()
			if child.ProcessState == nil || (err == nil) == (state == "failed-child") {
				t.Fatal("unexpected fixture child exit", err)
			}
			i := debInstallIntent{Schema: debInstallOriginSchema, Package: "syswarden-base", Boot: boot,
				Coordinator: apkNativeProcess{PID: os.Getpid()}, Backend: db.origin}
			manager := apkNativeProcess{PID: child.ProcessState.Pid(), ParentPID: os.Getpid(), Start: 456}
			if state == "wrong-child" {
				manager.PID++
			}
			pre, postHash := writeDEBInstallTestPhases(t, dir, i, manager, member)
			if state == "existing-exit" {
				raw, err := debInstallSuccessfulExit(i, pre, postHash)
				if err != nil {
					t.Fatal(err)
				}
				if err := writeAPKHookDirectoryRecord(dir, debInstallExitName, raw); err != nil {
					t.Fatal(err)
				}
			}
			if state == "replaced-journal" {
				if err := root.Rename("journal", "preserved-journal"); err != nil {
					t.Fatal(err)
				}
				if err := root.Mkdir("journal", 0700); err != nil {
					t.Fatal(err)
				}
			}
			err = finishSuccessfulDEBInstall(t.Context(), dir, db, i, nativeUpdateArchive{}, child.ProcessState)
			if _, lookup := dir.root.Lstat("closed.json"); !errors.Is(lookup, os.ErrNotExist) {
				t.Fatal("closed an installation without its backend lock", lookup)
			}
			switch state {
			case "existing-exit":
				if !errors.Is(err, os.ErrExist) {
					t.Fatal("accepted an existing successful-exit record", err)
				}
				return
			case "failed-child", "wrong-child", "replaced-journal":
				if _, lookup := dir.root.Lstat(debInstallExitName); err == nil || !errors.Is(lookup, os.ErrNotExist) {
					t.Fatal("issued success without its original journal and exited child", err, lookup)
				}
				return
			}
			if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EACCES) {
				t.Fatal("expected contention on the existing backend lock", err)
			}
			reader, err := openExistingPinnedServiceDirectory(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.close()
			if exit, err := readDEBInstallExit(reader, i, pre, postHash); err != nil || !validSHA256(exit) {
				t.Fatal("original successful exit lost to a competing native lock", err)
			}
			lock.Type = unix.F_UNLCK
			if err := unix.FcntlFlock(foreign.Fd(), unix.F_SETLK, &lock); err != nil {
				t.Fatal(err)
			}
			if state == "replaced" {
				if err := root.Rename("member", "original-member"); err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile("member", []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			changed := errors.New("installed generation changed")
			review := func(approve string) (string, error) {
				var digest string
				err := db.withLease(t.Context(), i.Backend, func() error {
					var err error
					_, digest, err = finishDEBInstallRecovery(reader, i, next, approve, func(_, post debInstallPhase) error {
						got, err := observe()
						if err != nil || got != post.Objects["member"] {
							return errors.Join(changed, err)
						}
						return nil
					})
					return err
				})
				return digest, err
			}
			digest, err := review("")
			if state == "replaced" {
				if !errors.Is(err, changed) || digest != "" {
					t.Fatal("review accepted a same-byte replacement", err)
				}
			} else if err != nil || !validSHA256(digest) {
				t.Fatal("original generation no longer reviewable", err)
			}
			if _, err := reader.root.Lstat("closed.json"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unapproved recovery review published a closure", err)
			}
			if state == "original" {
				if _, err := review(digest); err != nil {
					t.Fatal("approved recovery failed", err)
				}
			}
		})
	}
}
