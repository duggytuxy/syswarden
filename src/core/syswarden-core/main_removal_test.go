package main

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func checkedCoreTestIdentity(t *testing.T, name string, value int) uint32 {
	t.Helper()
	wide := int64(value)
	if wide < 0 || wide > math.MaxUint32 {
		t.Fatalf("effective %s is outside uint32: %d", name, value)
		return 0
	}
	return uint32(wide)
}

func coreTestIdentity(t *testing.T) (uint32, uint32) {
	t.Helper()
	return checkedCoreTestIdentity(t, "UID", os.Geteuid()), checkedCoreTestIdentity(t, "GID", os.Getegid())
}

func TestCoreRemovalTombstoneStartupGuard_SW2_FWBACKEND_001(t *testing.T) {
	root := t.TempDir()
	missingPath := filepath.Join(root, "missing", "removal-in-progress-v1")
	uid, gid := coreTestIdentity(t)
	present, err := inspectCoreRemovalTombstone(missingPath, uid, gid)
	if err != nil || present {
		t.Fatalf("absent state directory: present=%t err=%v", present, err)
	}

	state := filepath.Join(root, "syswarden")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, "removal-in-progress-v1")

	present, err = inspectCoreRemovalTombstone(path, uid, gid)
	if err != nil || present {
		t.Fatalf("absent tombstone: present=%t err=%v", present, err)
	}
	if err := os.WriteFile(path, []byte(coreRemovalTombstoneRecord), 0600); err != nil {
		t.Fatal(err)
	}
	present, err = inspectCoreRemovalTombstone(path, uid, gid)
	if err != nil || !present {
		t.Fatalf("exact tombstone: present=%t err=%v", present, err)
	}
	if err := os.WriteFile(path, []byte("modified\n"), 0600); err != nil {
		t.Fatal(err)
	}
	present, err = inspectCoreRemovalTombstone(path, uid, gid)
	if err == nil || !present {
		t.Fatalf("modified tombstone: present=%t err=%v", present, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "operator"), path); err != nil {
		t.Fatal(err)
	}
	present, err = inspectCoreRemovalTombstone(path, uid, gid)
	if err == nil || !present {
		t.Fatalf("symlink tombstone: present=%t err=%v", present, err)
	}

	target := filepath.Join(root, "operator-state")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	linkedState := filepath.Join(root, "linked-state")
	if err := os.Symlink(target, linkedState); err != nil {
		t.Fatal(err)
	}
	present, err = inspectCoreRemovalTombstone(
		filepath.Join(linkedState, "removal-in-progress-v1"), uid, gid,
	)
	if err == nil || !present {
		t.Fatalf("symlink state directory: present=%t err=%v", present, err)
	}
}

func TestCoreStartupRemovalFollowsFinalizingRename(t *testing.T) {
	uid, gid := coreTestIdentity(t)
	lib := t.TempDir()
	state := filepath.Join(lib, "syswarden")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(state, "removal-in-progress-v1")
	destination := filepath.Join(lib, ".syswarden-removal-finalizing-v1")
	var renameBeforeRead bool
	var calls []string
	inspect := func(path string, owner, group uint32) (bool, error) {
		calls = append(calls, path)
		if owner != 0 || group != 0 {
			t.Fatalf("startup requested non-root ownership %d:%d", owner, group)
		}
		switch path {
		case coreRemovalTombstonePath:
			if renameBeforeRead {
				if err := os.Rename(source, destination); err != nil {
					t.Fatal(err)
				}
				renameBeforeRead = false
			}
			return inspectCoreRemovalTombstone(source, uid, gid)
		case coreRemovalFinalizingPath:
			return inspectCoreRemovalTombstone(destination, uid, gid)
		default:
			t.Fatalf("unexpected startup removal path %q", path)
			return true, nil
		}
	}
	check := func(present, invalid bool) {
		t.Helper()
		calls = nil
		got, err := inspectCoreStartupRemoval(inspect)
		if got != present || (err != nil) != invalid {
			t.Fatalf("startup removal present=%v err=%v, want present=%v invalid=%v", got, err, present, invalid)
		}
		if len(calls) == 0 || calls[0] != coreRemovalTombstonePath {
			t.Fatalf("startup polled the wrong removal location first: %v", calls)
		}
	}
	check(false, false)
	if err := os.WriteFile(source, []byte(coreRemovalTombstoneRecord), 0600); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	renameBeforeRead = true
	check(true, false)
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, destination); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(destination, 0600); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	check(false, false)
}

func TestCoreRemovalGuardRunsBeforeRuntimeFilesystemMutation_SW2_FWBACKEND_001(t *testing.T) {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source")
	}
	source, err := os.ReadFile(filepath.Join(filepath.Dir(currentFile), "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(source)
	guard := strings.Index(content, "inspectCoreStartupRemoval(inspectCoreRemovalTombstone)")
	firstMutation := strings.Index(content, `os.MkdirAll("/var/log/syswarden"`)
	if guard < 0 || firstMutation < 0 || guard >= firstMutation {
		t.Fatalf("core startup guard ordering is not fail-closed: guard=%d mutation=%d", guard, firstMutation)
	}
}

func TestCoreHAStartupLeasePrecedesStatefulInitialization(t *testing.T) {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source")
	}
	source, err := os.ReadFile(filepath.Join(filepath.Dir(currentFile), "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(source)
	validated := strings.Index(content, "config.FirewallBackendForMutation()")
	reserved := strings.Index(content, "network.ReserveHAStartupLease()")
	if validated < 0 || reserved <= validated {
		t.Fatal("HA reservation must follow validated backend configuration")
	}
	for _, call := range []string{"logger.NewLogger(", "firewall.NewManager(", "network.PrepareRuntimeLifecycle(", "engine.NewEngine("} {
		if position := strings.Index(content, call); position < 0 || position <= reserved {
			t.Fatalf("HA reservation must precede %s", call)
		}
	}
	if !strings.Contains(content, "network.StartHAServerContextWithLease(ctx, fwManager, haStartupLease)") {
		t.Fatal("HA startup must receive the original daemon reservation")
	}
}
