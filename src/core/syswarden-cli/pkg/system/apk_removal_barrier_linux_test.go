//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type apkBarrierTestRequest struct{ Socket, Plan, Handoff, WireCase string }

// Model a native parent and an actual separate credential-bearing hook without
// invoking the host package manager. Fixed native-style argv reaches init before
// the testing flag parser. The only writes are within the private test fixture.
func init() {
	if os.Getenv("SYSWARDEN_TEST_APK_BARRIER_NATIVE") != "inert-v1" || len(os.Args) != 6 || os.Args[0] != "/sbin/apk" {
		return
	}
	if err := apkBarrierInertNative(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(84)
	}
	os.Exit(0)
}

func apkBarrierInertNative() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	lock, err := openAPKDatabaseLock(ctx, os.Getenv("SYSWARDEN_TEST_APK_BARRIER_HOST"), nil, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	selected := os.Args[5]
	output := "The following packages will be REMOVED:\n  " + selected + " (5.00.1-r0)\nAfter this operation, 47.8 MiB of disk space will be freed.\nDo you want to continue [Y/n]? Executing /etc/apk/commit_hooks.d/00-syswarden-removal-v1 pre-commit\n"
	if _, err := os.Stdout.WriteString(output); err != nil {
		return err
	}
	ready := os.NewFile(4, "barrier-ready")
	input := os.NewFile(3, "barrier-request")
	if ready == nil || input == nil {
		return errors.New("missing private fixture descriptors")
	}
	defer ready.Close()
	defer input.Close()
	if _, err := ready.Write([]byte{1}); err != nil {
		return err
	}
	var request apkBarrierTestRequest
	if err := json.NewDecoder(io.LimitReader(input, 4096)).Decode(&request); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalBarrierPeerHelper$") // #nosec G204 -- Exact test executable and fixed inert peer helper.
	command.Env = append(os.Environ(), "SYSWARDEN_TEST_APK_BARRIER_NATIVE=", "SYSWARDEN_TEST_APK_BARRIER_SOCKET="+request.Socket, "SYSWARDEN_TEST_APK_BARRIER_PLAN="+request.Plan, "SYSWARDEN_TEST_APK_BARRIER_HANDOFF="+request.Handoff, "SYSWARDEN_TEST_APK_BARRIER_WIRE="+request.WireCase)
	command.Stdout, command.Stderr = os.Stderr, os.Stderr
	return command.Run()
}

func TestAPKRemovalBarrierPeerHelper(t *testing.T) {
	path := os.Getenv("SYSWARDEN_TEST_APK_BARRIER_SOCKET")
	if path == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	connected, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", path)
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	conn := connected.(*net.UnixConn)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	parent, err := observeAPKNativeProcess(ctx, os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	self, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := bindAPKRemovalHookParent(ctx, parent, self.Executable); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := apkNativeHookPacket{Schema: apkRemovalHookObservationSchema, PlanSHA256: os.Getenv("SYSWARDEN_TEST_APK_BARRIER_PLAN"), HandoffSHA256: os.Getenv("SYSWARDEN_TEST_APK_BARRIER_HANDOFF"), Phase: "pre-commit", Status: "request"}
	if os.Getenv("SYSWARDEN_TEST_APK_BARRIER_WIRE") == "foreign-plan" {
		packet.PlanSHA256 = strings.Repeat("f", 64)
	}
	earlyRefusal := false
	switch os.Getenv("SYSWARDEN_TEST_APK_BARRIER_WIRE") {
	case "malformed-startup", "unbound-startup", "foreign-original-cli", "foreign-output", "changed-gate", "additional-hook", "omitted-hook", "mapped-base", "mapped-full", "mapped-foreign":
		earlyRefusal = true
	}
	if err := writeAPKHookPacket(conn, packet); err != nil {
		if earlyRefusal && errors.Is(err, syscall.EPIPE) {
			return
		}
		t.Fatal(err)
	}
	var received bytes.Buffer
	_, readErr := io.Copy(&received, conn)
	if received.Len() != 0 || readErr != nil && !(earlyRefusal && errors.Is(readErr, syscall.ECONNRESET)) {
		t.Fatal("barrier observation released the inert hook", readErr, received.Len())
	}
}

func TestAPKRemovalNativeArgumentsRequireInteractiveSingleIdentity(t *testing.T) {
	for _, name := range nativeProductPackageNames {
		got, err := apkRemovalNativeArguments(name)
		want := []string{"/sbin/apk", "--no-network", "--interactive", "-v", "del", name}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(got, err)
		}
	}
	for _, name := range []string{"", "--purge", "foreign", "syswarden-base foreign", "syswarden\x00"} {
		if _, err := apkRemovalNativeArguments(name); err == nil {
			t.Fatal("unbound native argument admitted", name)
		}
	}
}

func TestAPKRemovalBarrierComposesOneLiveTransaction(t *testing.T) {
	t.Setenv("GODEBUG", "decoratemappings=0")
	for _, kind := range []string{"base", "full", "startup-bound", "foreign-startup", "malformed-startup", "unbound-startup", "mapped-base", "mapped-full", "mapped-foreign", "foreign-plan", "foreign-original-cli", "foreign-helper", "foreign-native-generation", "foreign-lock", "foreign-output", "changed-world", "changed-database", "changed-gate", "additional-hook", "omitted-hook", "extra-removal", "tagged-original", "wrong-summary-gate", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			name := baseNativePackageName
			if kind == "full" || kind == "mapped-full" {
				name = compatibilityNativePackageName
			}
			host := apkHookInventoryFixture(t)
			root, err := os.OpenRoot(host)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			if err := root.Mkdir("lib/apk/db", 0700); err != nil {
				t.Fatal(err)
			}
			selected, world, database, _, _ := apkRemovalTestState(name)
			world = bytes.ReplaceAll(world, []byte("@local"), nil)
			if kind == "tagged-original" {
				world = append(world, []byte("unrelated@local\n")...)
			}
			gatePath := apkTransitionGateDirectory + "/" + apkRemovalGateName
			for path, raw := range map[string][]byte{"etc/apk/world": world, "lib/apk/db/installed": database, "lib/apk/db/lock": {}, gatePath: []byte("#!/bin/sh\n# Inert gate inventory only.\nexit 1\n")} {
				if err := root.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := root.Chmod(gatePath, 0755); err != nil { // #nosec G302 -- Private inert native hook fixture requires its executable mode.
				t.Fatal(err)
			}
			writer, err := root.OpenFile("output", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			output, err := root.Open("output")
			if err != nil {
				t.Fatal(err)
			}
			defer output.Close()
			request, send, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer request.Close()
			defer send.Close()
			ready, signal, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer ready.Close()
			defer signal.Close()
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, self) // #nosec G204 -- Exact test executable, inert init marker and fixed native-style arguments.
			command.Args, err = apkRemovalNativeArguments(name)
			if err != nil {
				t.Fatal(err)
			}
			command.Env = append(os.Environ(), "SYSWARDEN_TEST_APK_BARRIER_NATIVE=inert-v1", "SYSWARDEN_TEST_APK_BARRIER_HOST="+host)
			command.ExtraFiles = []*os.File{request, signal}
			command.Stdout = writer
			var diagnostic bytes.Buffer
			command.Stderr = &diagnostic
			join, err := startNativeRPMGuardChild(command)
			if err != nil {
				t.Fatal(err)
			}
			defer join()
			waited := false
			defer func() {
				if !waited {
					_ = command.Process.Kill()
					_ = command.Wait()
				}
			}()
			if err := ready.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var notification [1]byte
			if _, err := io.ReadFull(ready, notification[:]); err != nil || notification[0] != 1 {
				t.Fatal("inert native parent did not become ready", err)
			}
			supervisor, err := observeAPKNativeProcess(ctx, os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			native, err := observeAPKNativeProcess(ctx, command.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil {
				t.Fatal(err)
			}
			binding := apkRemovalSnapshotBinding{selected, strings.TrimSpace(string(boot)), supervisor.PID, supervisor.Start, supervisor.Executable.SHA256}
			snapshot, snapshotDigest, err := sealAPKRemovalOriginalSnapshot(binding, world, database)
			if err != nil {
				t.Fatal(err)
			}
			defer snapshot.Close()
			lock, err := captureAPKDatabaseLock(ctx, host)
			if err != nil {
				t.Fatal(err)
			}
			gate, err := readAPKNativeHook(root, gatePath)
			if err != nil {
				t.Fatal(err)
			}
			hooks, err := captureAPKRemovalHooks(ctx, host, &gate)
			if err != nil {
				t.Fatal(err)
			}
			plan := apkRemovalBarrierPlan{Original: binding, SnapshotSHA256: snapshotDigest, Supervisor: supervisor, Native: native, Helper: supervisor.Executable, Lock: *lock, Gate: gate, Hooks: *hooks}
			if strings.Contains(kind, "startup") {
				plan.RuntimeSHA256 = strings.Repeat("a", 64)
				plan.StartupSHA256 = strings.Repeat("b", 64)
			}
			var runtimeInputs []apkRemovalRuntimeBinding
			if strings.HasPrefix(kind, "mapped-") {
				runtimeInputs = apkMappedRuntimeFixtureBindings(t, native)
				plan.RuntimeSHA256, err = apkRemovalRuntimeBindingsDigest(runtimeInputs)
				if err != nil {
					t.Fatal(err)
				}
			}
			digest, err := apkRemovalBarrierPlanDigest(plan)
			if err != nil {
				t.Fatal(err)
			}
			// Use a short private path below the fixture parent's temp mount, not
			// the long subtest name, to stay within Linux's Unix socket bound.
			socketRoot, err := os.MkdirTemp(os.TempDir(), "ab-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(socketRoot)
			address := filepath.Join(socketRoot, "s")
			listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: address, Net: "unixpacket"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			raw, err := listener.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var optionErr error
			if err := raw.Control(func(fd uintptr) { optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) }); err != nil || optionErr != nil {
				t.Fatal(err, optionErr)
			}
			if err := listener.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			handoff := strings.Repeat("b", 64)
			if err := json.NewEncoder(send).Encode(apkBarrierTestRequest{address, digest, handoff, kind}); err != nil {
				t.Fatal(err)
			}
			conn, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			switch kind {
			case "foreign-startup":
				plan.StartupSHA256 = strings.Repeat("c", 64)
			case "malformed-startup":
				plan.StartupSHA256 = "malformed"
			case "unbound-startup":
				plan.RuntimeSHA256 = ""
			case "mapped-foreign":
				runtimeInputs[0].File.SHA256 = strings.Repeat("a", 64)
			case "foreign-original-cli":
				plan.Original.CLISHA256 = strings.Repeat("a", 64)
			case "foreign-helper":
				plan.Helper.Identity.Inode++
			case "foreign-native-generation":
				plan.Native.Start++
			case "foreign-lock":
				plan.Lock.Lock.Inode++
			case "foreign-output":
				foreign, err := root.OpenFile("foreign", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
				if err != nil {
					t.Fatal(err)
				}
				defer foreign.Close()
				output = foreign
			case "changed-world":
				if err := root.WriteFile("etc/apk/world", append(bytes.Clone(world), []byte("new-world-root\n")...), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-database":
				if err := root.WriteFile("lib/apk/db/installed", append(bytes.Clone(database), '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-gate":
				if err := root.WriteFile(gatePath, []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			case "additional-hook":
				if err := root.WriteFile(apkTransitionGateDirectory+"/administrator", []byte("retained administrator bytes"), 0600); err != nil {
					t.Fatal(err)
				}
			case "omitted-hook":
				plan.Hooks.Entries = nil
			case "extra-removal", "wrong-summary-gate":
				content, err := root.ReadFile("output")
				if err != nil {
					t.Fatal(err)
				}
				if kind == "extra-removal" {
					content = bytes.Replace(content, []byte("After this operation,"), []byte("  libexample (2-r0)\nAfter this operation,"), 1)
				} else {
					content = bytes.ReplaceAll(content, []byte(apkRemovalGateName), []byte(apkTransitionGateName))
				}
				if err := root.WriteFile("output", content, 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			}
			beforeWorld, err := root.ReadFile("etc/apk/world")
			if err != nil {
				t.Fatal(err)
			}
			beforeDB, err := root.ReadFile("lib/apk/db/installed")
			if err != nil {
				t.Fatal(err)
			}
			var got apkRemovalBarrierObservation
			var observedErr error
			if strings.HasPrefix(kind, "mapped-") {
				var joined apkRemovalRuntimeBarrierObservation
				joined, observedErr = observeAPKRemovalRuntimeBarrier(ctx, host, conn, snapshot, output, plan, handoff, runtimeInputs)
				if kind != "mapped-foreign" && (errors.Is(observedErr, unix.EPERM) || errors.Is(observedErr, unix.EACCES)) {
					t.Skip("host mapped-file capability unavailable; positive composed native observation remains required")
				}
				got = joined.Barrier
				if observedErr == nil && (joined.Runtime.Native != native || joined.Runtime.InputsSHA256 != plan.RuntimeSHA256) {
					t.Fatal("runtime report detached from the peer-bound plan")
				}
			} else {
				got, observedErr = observeAPKRemovalBarrier(ctx, host, conn, snapshot, output, plan, handoff)
			}
			valid := kind == "base" || kind == "full" || kind == "startup-bound" || kind == "mapped-base" || kind == "mapped-full"
			if (observedErr == nil) != valid {
				t.Fatal("unexpected composed barrier verdict", observedErr)
			}
			if valid && (got.PlanSHA256 != digest || got.Peer.Native != native || got.State.Native != native || got.Output.Native != native || got.Summary.PackageName != name || got.Summary.OutputSHA256 != got.Output.SHA256 || got.State.DescriptorLock.Descriptor == "") {
				t.Fatal("composed observation lost a live transaction binding")
			}
			for path, original := range map[string][]byte{"etc/apk/world": beforeWorld, "lib/apk/db/installed": beforeDB} {
				current, err := root.ReadFile(path)
				if err != nil || !bytes.Equal(current, original) {
					t.Fatal("read-only composed observation changed native state", err)
				}
			}
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
			err = command.Wait()
			waited = true
			if err != nil && kind != "cancelled" {
				t.Fatal("inert process tree did not close", err, diagnostic.String())
			}
		})
	}
}
