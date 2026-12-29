//go:build linux

package system

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalKeeperRecoveryRequiresOriginalCustody(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "not-a-snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	keeper := apkNativeProcess{PID: os.Getpid() + 10, ParentPID: os.Getpid()}
	helper := apkNativeProcess{PID: os.Getpid() + 13, ParentPID: os.Getpid() + 12}
	plan := apkRemovalBarrierPlan{Supervisor: apkNativeProcess{PID: os.Getpid() + 11, ParentPID: keeper.PID}, Native: apkNativeProcess{PID: os.Getpid() + 12, ParentPID: os.Getpid() + 11}}
	for _, kind := range []string{"nil-context", "cancelled", "missing-snapshot", "missing-role", "extra-role", "foreign-keeper", "foreign-supervisor", "foreign-native", "foreign-helper", "unbound-plan"} {
		t.Run(kind, func(t *testing.T) {
			ctx, p, k, h, snapshot := t.Context(), plan, keeper, helper, file
			handles := []*os.File{file, file, file, file}
			switch kind {
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "missing-snapshot":
				snapshot = nil
			case "missing-role":
				handles = handles[:3]
			case "extra-role":
				handles = append(handles, file)
			case "foreign-keeper":
				k.ParentPID = 1
			case "foreign-supervisor":
				p.Supervisor.ParentPID = 1
			case "foreign-native":
				p.Native.ParentPID = 1
			case "foreign-helper":
				h.ParentPID = 1
			}
			kept, err := captureAPKRemovalKeeperRecovery(ctx, t.TempDir(), p, snapshot, k, h, handles)
			if err == nil || kept != nil {
				t.Fatal("incomplete original custody accepted", err)
			}
			if _, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0); err != nil {
				t.Fatal("caller descriptor lost", err)
			}
		})
	}
}

func TestAPKRemovalKeeperRecoveryRefusesLiveOriginalHandles(t *testing.T) {
	original, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(original)
	snapshot, err := os.CreateTemp(t.TempDir(), "inert-snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	for _, kind := range []string{"live-family", "canceled-context", "closed-handle", "non-process-handle"} {
		t.Run(kind, func(t *testing.T) {
			c := &apkRemovalKeeperRecovery{host: t.TempDir()}
			for range 4 {
				fd, err := unix.FcntlInt(uintptr(original), unix.F_DUPFD_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				c.handles = append(c.handles, os.NewFile(uintptr(fd), "inert-original-handle"))
			}
			fd, err := unix.FcntlInt(snapshot.Fd(), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			c.snapshot = os.NewFile(uintptr(fd), "inert-snapshot-copy")
			ctx := t.Context()
			if kind == "canceled-context" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if kind == "closed-handle" {
				if err := c.handles[0].Close(); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "non-process-handle" {
				if err := c.handles[0].Close(); err != nil {
					t.Fatal(err)
				}
				fd, err := unix.FcntlInt(snapshot.Fd(), unix.F_DUPFD_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				c.handles[0] = os.NewFile(uintptr(fd), "not-a-process")
			}
			lease, err := c.Observe(ctx)
			if err == nil || lease != nil || !c.failed {
				t.Fatal("unproven family accepted", err)
			}
			if lease, err = c.Observe(t.Context()); err == nil || lease != nil {
				t.Fatal("refused custody reused")
			}
			closeErr := c.Close()
			if kind != "closed-handle" && closeErr != nil {
				t.Fatal(closeErr)
			}
			if err := c.Close(); err != nil {
				t.Fatal("idempotent close failed", err)
			}
			if _, err := unix.FcntlInt(uintptr(original), unix.F_GETFD, 0); err != nil {
				t.Fatal("original handle lost", err)
			}
			if _, err := unix.FcntlInt(snapshot.Fd(), unix.F_GETFD, 0); err != nil {
				t.Fatal("original snapshot lost", err)
			}
		})
	}
}

func TestAPKRemovalKeeperRecoveryAbsentOrClosed(t *testing.T) {
	for _, c := range []*apkRemovalKeeperRecovery{nil, {}, {closed: true}, {failed: true}} {
		if lease, err := c.Observe(t.Context()); err == nil || lease != nil {
			t.Fatal("absent custody accepted")
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var lease *apkRemovalKeeperRecoveryLease
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (&apkRemovalKeeperRecoveryLease{}).Close(); err != nil {
		t.Fatal(err)
	}
}

// These inert fixtures exercise the read-only recovery decision after exit.
// They do not replace the separate original-role constructor and native tests.
func TestAPKRemovalKeeperExitHelper(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_KEEPER_EXIT") != "inert-v1" {
		return
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

func TestAPKRemovalKeeperRecoveryPreservesChangedState(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), self, "-test.run=^TestAPKRemovalKeeperExitHelper$") // #nosec G204 -- Fixed inert helper in this exact test executable.
	child.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_EXIT=inert-v1")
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
	original, err := unix.PidfdOpen(child.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(original)
	if err = input.Close(); err != nil {
		t.Fatal(err)
	}
	if err = child.Wait(); err != nil {
		t.Fatal(err)
	}
	supervisor, err := observeAPKNativeProcess(t.Context(), os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range nativeProductPackageNames {
		for _, kind := range []string{"unchanged", "world-drift", "database-drift", "gate-drift", "additional-hook", "lock-replaced", "lock-contended", "foreign-boot", "wrong-snapshot"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				host := apkHookInventoryFixture(t)
				root, err := os.OpenRoot(host)
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				if err = root.Mkdir("lib/apk/db", 0700); err != nil {
					t.Fatal(err)
				}
				selected, world, database, _, _ := apkRemovalTestState(name)
				gatePath := apkTransitionGateDirectory + "/" + apkRemovalGateName
				files := map[string][]byte{"etc/apk/world": world, "lib/apk/db/installed": database, "lib/apk/db/lock": {}, gatePath: []byte("#!/bin/sh\n# Inert recovery inventory.\nexit 1\n")}
				for path, data := range files {
					if err = root.WriteFile(path, data, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err = root.Chmod(gatePath, 0755); err != nil {
					t.Fatal(err)
				} // #nosec G302 -- Executable private hook fixture, never run.
				lock, err := captureAPKDatabaseLock(t.Context(), host)
				if err != nil {
					t.Fatal(err)
				}
				gate, err := readAPKNativeHook(root, gatePath)
				if err != nil {
					t.Fatal(err)
				}
				hooks, err := captureAPKRemovalHooks(t.Context(), host, &gate)
				if err != nil {
					t.Fatal(err)
				}
				binding := apkRemovalSnapshotBinding{selected, boot, supervisor.PID, supervisor.Start, supervisor.Executable.SHA256}
				if kind == "foreign-boot" {
					binding.BootID = "11111111-1111-4111-8111-111111111111"
					if binding.BootID == boot {
						t.Fatal("foreign boot fixture unexpectedly matches current boot")
					}
				}
				snapshot, digest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
				if err != nil {
					t.Fatal(err)
				}
				plan := apkRemovalBarrierPlan{Original: binding, SnapshotSHA256: digest, Supervisor: supervisor, Native: apkNativeProcess{PID: supervisor.PID + 100, ParentPID: supervisor.PID, Start: 1, Executable: supervisor.Executable}, Helper: supervisor.Executable, Lock: *lock, Gate: gate, Hooks: *hooks}
				if _, err = apkRemovalBarrierPlanDigest(plan); err != nil {
					t.Fatal(err)
				}
				c := &apkRemovalKeeperRecovery{host: host, plan: plan, snapshot: snapshot}
				defer c.Close()
				// A single retained exited process is duplicated for this observation-only
				// fixture. It is never passed off as authenticated four-role custody.
				for range 4 {
					fd, e := unix.FcntlInt(uintptr(original), unix.F_DUPFD_CLOEXEC, 0)
					if e != nil {
						t.Fatal(e)
					}
					c.handles = append(c.handles, os.NewFile(uintptr(fd), "inert-exited-process"))
				}
				var contender *apkDatabaseLock
				switch kind {
				case "world-drift":
					err = root.WriteFile("etc/apk/world", append(bytes.Clone(world), []byte("administrator-added\n")...), 0600)
				case "database-drift":
					err = root.WriteFile("lib/apk/db/installed", append(bytes.Clone(database), '\n'), 0600)
				case "gate-drift":
					err = root.WriteFile(gatePath, []byte("administrator replacement\n"), 0600)
				case "additional-hook":
					err = root.WriteFile(apkTransitionGateDirectory+"/administrator-hook", []byte("#!/bin/sh\nexit 1\n"), 0755) // #nosec G306 -- [0755] Create a second hook with the native 0755 mode to isolate an inventory change.
				case "lock-replaced":
					err = root.Rename("lib/apk/db/lock", "lib/apk/db/lock-retained")
					if err == nil {
						err = root.WriteFile("lib/apk/db/lock", nil, 0600)
					}
				case "lock-contended":
					contender, err = openAPKDatabaseLock(t.Context(), host, lock, true)
					if contender != nil {
						defer contender.Close()
					}
				case "wrong-snapshot":
					c.plan.SnapshotSHA256 = strings.Repeat("f", 64)
				}
				if err != nil {
					t.Fatal(err)
				}
				preserved := map[string][]byte{}
				for path := range files {
					raw, e := root.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					preserved[path] = raw
				}
				if kind == "additional-hook" {
					path := apkTransitionGateDirectory + "/administrator-hook"
					raw, e := root.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					preserved[path] = raw
				}
				lease, err := c.Observe(t.Context())
				if kind == "unchanged" {
					if err != nil || lease == nil {
						t.Fatal("unchanged original state refused", err)
					}
					if lease.Observation.WorldSHA256 != apkTransitionDigest(world) || lease.Observation.DatabaseSHA256 != apkTransitionDigest(database) || lease.Observation.OriginalHandlesReaped != 4 {
						t.Fatal("original observation differs")
					}
					for _, mode := range []int{unix.LOCK_EX, unix.LOCK_SH} {
						other, e := openAPKDatabaseLock(t.Context(), host, lock, false)
						if e != nil {
							t.Fatal(e)
						}
						e = unix.Flock(int(other.file.Fd()), mode|unix.LOCK_NB)
						closed := other.Close()
						if !errors.Is(e, unix.EWOULDBLOCK) || closed != nil {
							t.Fatal("lease did not exclude contender", e, closed)
						}
					}
					if err = lease.Close(); err != nil {
						t.Fatal(err)
					}
				} else if err == nil || lease != nil {
					if lease != nil {
						_ = lease.Close()
					}
					t.Fatal("changed or contended state accepted")
				}
				for path, want := range preserved {
					actual, e := root.ReadFile(path)
					if e != nil || !bytes.Equal(actual, want) {
						t.Fatal("recovery overwrote preserved state", path, e)
					}
				}
				if contender != nil {
					if err = contender.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if kind != "lock-replaced" {
					after, e := openAPKDatabaseLock(t.Context(), host, lock, true)
					if e != nil {
						t.Fatal("refusal leaked exclusive lock", e)
					}
					if e = after.Close(); e != nil {
						t.Fatal(e)
					}
				}
				if lease, err := c.Observe(t.Context()); err == nil || lease != nil {
					t.Fatal("one-shot recovery custody reused")
				}
			})
		}
	}
}

func TestAPKRemovalKeeperRecoveryRequiresReapingBeyondExit(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), self, "-test.run=^TestAPKRemovalKeeperExitHelper$") // #nosec G204 -- Exact inert current test executable.
	child.Env = append(os.Environ(), "SYSWARDEN_TEST_KEEPER_EXIT=inert-v1")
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
	handle := os.NewFile(uintptr(fd), "original-reap-test")
	defer handle.Close()
	if done, err := apkRemovalOriginalProcessReaped(t.Context(), handle); err != nil || done {
		t.Fatal("live child admitted", err)
	}
	if err = input.Close(); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(5 * time.Second)
	for {
		dead, e := apkRemovalLockOwnerExited(t.Context(), handle)
		if e != nil {
			t.Fatal(e)
		}
		if dead {
			break
		}
		if time.Now().After(until) {
			t.Fatal("inert child exit timeout")
		}
		time.Sleep(time.Millisecond)
	}
	if done, err := apkRemovalOriginalProcessReaped(t.Context(), handle); err != nil || done {
		t.Fatal("unreaped zombie admitted", err)
	}
	if err = child.Wait(); err != nil {
		t.Fatal(err)
	}
	if done, err := apkRemovalOriginalProcessReaped(t.Context(), handle); err != nil || !done {
		t.Fatal("retained reaped identity refused", err)
	}
	t.Run("preserve-terminal-closure-error", func(t *testing.T) {
		launch := &apkRemovalKeeperSupervisorLaunch{supervisorHandle: handle}
		launch.state = &apkRemovalKeeperSupervisorLaunchState{owner: launch, nativeLockAttempted: true}
		owner := &apkRemovalKeeperStoppedLock{launch: launch}
		owner.owner = owner
		launch.state.nativeLockOwner = owner
		// The original snapshot has a different owner. After reaping,
		// the failed closure is terminal and must survive another attempt.
		owner.original = &apkRemovalStoppedOriginal{}
		first := owner.CloseAfterReaping(t.Context())
		if first == nil || !owner.closed {
			t.Fatal("terminal snapshot refusal did not close the stopped owner")
		}
		if again := owner.CloseAfterReaping(t.Context()); again != first {
			t.Fatal("second close erased the terminal refusal")
		}
	})
	if err = handle.Close(); err != nil {
		t.Fatal(err)
	}
	if done, err := apkRemovalOriginalProcessReaped(t.Context(), handle); err == nil || done {
		t.Fatal("closed handle admitted")
	}
}
