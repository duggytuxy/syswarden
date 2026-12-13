//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This exercises the actual pre-advance handle transfer against an original
// successful flock stop. Only the lock and synthetic native image are created
// under temporary directories. The owner links below are inert test scaffolding,
// not signed-source admission, journal authority or permission to resume APK.
func TestAPKRemovalFirstHookOriginalStoppedHandles(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	for _, mode := range []string{"original", "foreign-repositories", "repeated-transfer", "copied-keeper", "copied-first-hook", "advanced-stop", "stale-generation", "wrong-pidfd", "closed-reference", "unbounded-context", "canceled-context"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalFirstHookStoppedHandlesProcessHelper$", "-test.timeout=22s") // #nosec G204 -- Exact current test executable, fixed inert helper only.
			for _, value := range os.Environ() {
				if !strings.HasPrefix(value, "SYSWARDEN_TEST_FIRST_HOOK_HANDLES=") && !strings.HasPrefix(value, "SYSWARDEN_TEST_FIRST_HOOK_TRACE_") && !strings.HasPrefix(value, "SYSWARDEN_TEST_LOCK_BOUNDARY_") {
					command.Env = append(command.Env, value)
				}
			}
			command.Env = append(command.Env, "SYSWARDEN_TEST_FIRST_HOOK_HANDLES="+mode)
			output, err := command.CombinedOutput()
			if err != nil || !bytes.Contains(output, []byte("first-hook-stopped-handles-verified "+mode+"\n")) {
				t.Fatalf("original stopped-handle scenario failed: %v: %s", err, output)
			}
			t.Logf("inert stopped-handle result: %s", output)
		})
	}
}

func TestAPKRemovalFirstHookStoppedHandlesProcessHelper(t *testing.T) {
	mode := os.Getenv("SYSWARDEN_TEST_FIRST_HOOK_HANDLES")
	if mode == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	host := t.TempDir()
	if err := os.MkdirAll(filepath.Join(host, "lib/apk/db"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, "lib/apk/db/lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	imageDirectory := t.TempDir()
	if err := writeSystemTestFileAt(imageDirectory, "inert-native", apkFirstHookTraceTestELF(host, self, "hold", "held"), 0700); err != nil {
		t.Fatal(err)
	}
	image, err := os.OpenInRoot(imageDirectory, "inert-native")
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	identity := apkLockBoundaryTestImage(t, image)
	parent, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil {
		t.Fatal(err)
	}
	named, err := openAPKDatabaseLock(ctx, host, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer named.Close()
	boundary := &apkRemovalFamilyLockBoundary{host: host, named: named, nativeImage: identity, selected: "syswarden-base", boot: boot, supervisor: parent, readable: map[string]nativeActivationRuntimeFile{}, absent: map[string]bool{}, opened: map[int]apkRemovalNativeOpenedInput{}, rootFD: -1, lockFD: -1}
	boundary.owner = boundary
	if err := boundary.prepareLaunchIO(ctx); err != nil {
		t.Fatal(err)
	}
	family, err := startAPKRemovalLockBoundaryTestFamily(t, ctx, boundary, image, "held")
	if err != nil {
		t.Fatal(err)
	}
	var stop *apkRemovalFamilyLockStop
	var retained []*os.File
	defer func() {
		cleanup, finish := context.WithTimeout(context.Background(), 6*time.Second)
		defer finish()
		final := family.Close(cleanup)
		if raw, err := json.Marshal(final.Record); err != nil {
			t.Error(err)
		} else {
			_, _ = fmt.Fprintln(os.Stdout, "first-hook-stopped-handles-family-record", string(raw))
		}
		if !final.Record.CleanupComplete || !final.Record.OriginalGroupsReaped || !final.Record.WaitChildrenExhausted {
			t.Error("inert stopped-handle family cleanup incomplete", final.Err)
		}
		if stop != nil {
			reaped, err := apkRemovalOriginalProcessReaped(t.Context(), stop.handle)
			if err != nil || !reaped {
				t.Error("original native was not actually reaped", err)
			}
		}
		raw, err := boundary.diagnostics.readSnapshot(cleanup)
		if err != nil || len(raw) != 0 {
			t.Error("native advanced or helper sentinel executed before transfer", string(raw), err)
		}
		for _, handle := range retained {
			if handle != nil && handle.Fd() <= 1<<31-1 {
				if err := handle.Close(); err != nil {
					t.Error(err)
				}
			}
		}
		if stop != nil {
			if err := stop.CloseAfterReaping(cleanup); err != nil {
				t.Error(err)
			}
		}
		if err := boundary.CloseAfterReaping(cleanup); err != nil {
			t.Error(err)
		}
	}()
	stop, err = family.AwaitNativeLockStop(ctx)
	if err != nil || stop == nil {
		t.Fatal("synthetic native did not reach its actual original flock stop", err)
	}
	if err := unix.Flock(int(named.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("original native does not hold its actual temporary flock", err)
	}
	before, err := readAPKRemovalFamilyTask(stop.native.PID)
	if err != nil || before.State != "t" || before.Tracer != stop.tracer || before.Start != stop.native.Start {
		t.Fatal("actual original native is not at the retained ptrace stop", before, err)
	}
	// The old generic route must still reject the actual stopped native. The
	// fixed test fails with this exact class when run against the old loop body.
	generic, genericErr := duplicateAPKRemovalProcessHandle(ctx, stop.handle, stop.native)
	if generic != nil || genericErr == nil || apkRemovalPreparationRefusalClass(genericErr) != "process-handle-07" {
		if generic != nil {
			_ = generic.Close()
		}
		t.Fatal("generic live-process validation changed its stopped-task boundary", genericErr)
	}
	duplicate := func(original *os.File) *os.File {
		t.Helper()
		fd, err := unix.FcntlInt(original.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		handle := os.NewFile(uintptr(fd), "inert-original-stopped-reference")
		retained = append(retained, handle)
		return handle
	}
	supervisorFD, err := unix.PidfdOpen(parent.PID, 0)
	if err != nil {
		t.Fatal(err)
	}
	supervisorHandle := os.NewFile(uintptr(supervisorFD), "inert-original-supervisor-reference")
	retained = append(retained, supervisorHandle)
	launch := &apkRemovalKeeperSupervisorLaunch{supervisor: parent, nativeIdentity: identity, selected: apkRemovalNativeIdentity{PackageName: "syswarden-base"}}
	launch.state = &apkRemovalKeeperSupervisorLaunchState{owner: launch, nativeLockAttempted: true}
	source := &apkRemovalLaunchSource{launch: launch}
	launch.source = source
	kept := &apkRemovalKeeperStoppedLock{launch: launch, nativeHandle: duplicate(stop.handle), supervisorHandle: supervisorHandle, nativeBound: true, offer: apkRemovalNativeLockStopOffer{Native: stop.native, Supervisor: parent, Tracer: stop.tracer, StopSequence: stop.sequence, Repositories: stop.repositories}}
	kept.owner = kept
	launch.state.nativeLockOwner = kept
	consumers := &apkRemovalConsumerCustody{launch: launch, source: source, kept: kept}
	consumers.owner = consumers
	launch.state.consumerOwner = consumers
	hook := &apkRemovalFirstHookKeeper{consumers: consumers}
	hook.owner = hook
	consumers.firstHook = hook
	originalNative := kept.nativeHandle
	wantSuccess := mode == "original" || mode == "repeated-transfer"
	transferContext := ctx
	switch mode {
	case "original", "repeated-transfer":
	case "foreign-repositories":
		foreign, err := newAPKRemovalEmptyRepositories(ctx, parent)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := foreign.CloseAfterReaping(ctx); err != nil {
				t.Error(err)
			}
		}()
		kept.offer.Repositories = foreign.binding
	case "copied-keeper":
		// Construct a copy without copying a live mutex. Its original owner
		// pointer deliberately still names the original keeper.
		copied := &apkRemovalKeeperStoppedLock{owner: kept, launch: launch, offer: kept.offer, supervisorHandle: kept.supervisorHandle, nativeHandle: kept.nativeHandle, nativeBound: true}
		consumers.kept, launch.state.nativeLockOwner = copied, copied
	case "copied-first-hook":
		copied := &apkRemovalFirstHookKeeper{owner: hook, consumers: consumers}
		hook, consumers.firstHook = copied, copied
	case "advanced-stop":
		kept.advanced = true
	case "stale-generation":
		kept.offer.Native.Start++
	case "wrong-pidfd":
		kept.nativeHandle = supervisorHandle
	case "unbounded-context":
		transferContext = context.Background()
	case "canceled-context":
		canceled, finish := context.WithCancel(ctx)
		finish()
		transferContext = canceled
	case "closed-reference":
		if err := kept.nativeHandle.Close(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unsupported inert stopped-handle mode", mode)
	}
	err = hook.retainOriginalHandles(transferContext, consumers)
	retained = append(retained, hook.nativeHandle, hook.supervisorHandle)
	if wantSuccess {
		if err != nil {
			t.Fatalf("original stopped-handle transfer refused: class=%s: %v", apkRemovalPreparationRefusalClass(err), err)
		}
		for _, pair := range []struct {
			handle *os.File
			pid    int
		}{{hook.nativeHandle, stop.native.PID}, {hook.supervisorHandle, parent.PID}} {
			if pair.handle == nil || pair.handle == originalNative || pair.handle == supervisorHandle {
				t.Fatal("original transfer did not retain a distinct handle")
			}
			pid, _, targetErr := apkRemovalFamilyPidfdTarget(int(pair.handle.Fd()))
			flags, flagErr := unix.FcntlInt(pair.handle.Fd(), unix.F_GETFD, 0)
			exited, liveErr := apkRemovalLockOwnerExited(t.Context(), pair.handle)
			if targetErr != nil || pid != pair.pid || flagErr != nil || flags != unix.FD_CLOEXEC || liveErr != nil || exited {
				t.Fatal("duplicated original handle lost target, flags or liveness", pid, flags, exited, targetErr, flagErr, liveErr)
			}
		}
		if mode == "repeated-transfer" {
			native, supervisor := hook.nativeHandle, hook.supervisorHandle
			if err := hook.retainOriginalHandles(ctx, consumers); err == nil || hook.nativeHandle != native || hook.supervisorHandle != supervisor {
				t.Fatal("second original transfer was accepted or replaced retained handles", err)
			}
		}
	} else if err == nil || hook.nativeHandle != nil || hook.supervisorHandle != nil {
		t.Fatal("invalid original stopped custody retained handles", err)
	}
	// Close only the successful new duplicates, then independently prove the
	// original controller pidfd and the actual stopped task remain usable.
	if wantSuccess {
		if err := errors.Join(hook.nativeHandle.Close(), hook.supervisorHandle.Close()); err != nil {
			t.Fatal(err)
		}
		if err := kept.checkStoppedNative(ctx); err != nil {
			t.Fatal("closing duplicates damaged original stopped keeper custody", err)
		}
	}
	after, err := readAPKRemovalFamilyTask(stop.native.PID)
	if err != nil || after != before || stop.state.advanced.Load() {
		t.Fatal("handle transfer changed the actual original stopped task or phase", before, after, err)
	}
	pid, _, err := apkRemovalFamilyPidfdTarget(int(stop.handle.Fd()))
	if err != nil || pid != stop.native.PID {
		t.Fatal("retained controller handle was consumed or replaced", err)
	}
	if _, err := family.originalNativeLockStop(ctx, stop); err != nil {
		t.Fatal("actual original flock stop did not remain owned", err)
	}
	_, _ = fmt.Fprintln(os.Stdout, "first-hook-stopped-handles-verified", mode)
}
