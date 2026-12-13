//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Only the synthetic native below supplies this exact argv and marker. This
// inert helper is the actual original test executable, not an APK hook or a
// production source authority. Its first visible byte is a test sentinel.
func init() {
	mode := os.Getenv("SYSWARDEN_TEST_FIRST_HOOK_TRACE_HELPER")
	if mode == "" || len(os.Args) != 4 || !strings.HasPrefix(os.Args[0], "/proc/") || !strings.HasSuffix(os.Args[0], "/fd/3") || os.Args[2] != apkRemovalFirstHookGateArgument || os.Args[3] != "pre-commit" {
		return
	}
	if mode == "forbidden" {
		_, _ = unix.Write(1, []byte("X"))
		os.Exit(91)
	}
	if mode != "hold" && mode != "exit" && mode != "foreign-birth" && mode != "second-exec" {
		os.Exit(92)
	}
	if n, err := unix.Write(1, []byte("H")); err != nil || n != 1 {
		os.Exit(93)
	}
	switch mode {
	case "exit":
		os.Exit(0)
	case "foreign-birth":
		self, err := os.Executable()
		if err != nil {
			os.Exit(94)
		}
		child := exec.Command(self) // #nosec G204 -- Exact current inert test image; actual tracer must refuse this extra process before it resumes.
		child.Args = append([]string(nil), os.Args...)
		child.Env = []string{"SYSWARDEN_TEST_FIRST_HOOK_TRACE_HELPER=forbidden"}
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		_ = child.Run()
		os.Exit(95)
	case "second-exec":
		// The interpreter came from the keeper's descriptor across a mount
		// namespace. Its rendered pathname need not name a file in this root.
		err := unix.Exec("/proc/self/exe", os.Args, []string{"SYSWARDEN_TEST_FIRST_HOOK_TRACE_HELPER=forbidden"})
		_, _ = fmt.Fprintln(os.Stderr, "inert self exec failed:", err)
		os.Exit(97)
	}
	for {
		_ = unix.Pause()
	}
}

func apkFirstHookTraceTestEnvironment(mode string) []string {
	var env []string
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "SYSWARDEN_TEST_FIRST_HOOK_TRACE_") && !strings.HasPrefix(value, "SYSWARDEN_TEST_LOCK_BOUNDARY_") {
			env = append(env, value)
		}
	}
	return append(env, "SYSWARDEN_TEST_FIRST_HOOK_TRACE_ROLE=keeper", "SYSWARDEN_TEST_FIRST_HOOK_TRACE_MODE="+mode)
}

// Each scenario owns a separate disposable keeper subreaper and supervisor.
// The actual keeper close and actual trace controller must jointly prove reaping.
// The ELF touches only a temporary lock and inherited pipes/output. No package
// manager, system path mutation, native hook or saved authority is exercised.
func TestAPKRemovalFirstHookTraceOriginalPhaseAndPrematureExit(t *testing.T) {
	if !apkRemovalCapabilityTestRoot(t) {
		return
	}
	for _, mode := range []string{"held", "wrong-cwd", "replaced-gate", "absolute-gate", "helper-extra-descriptor", "consumed-stop", "copied-stop", "copied-phase", "foreign-phase", "second-advance", "wrong-exec", "wrong-command", "second-birth", "foreign-birth", "second-exec", "helper-exit", "native-exit"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalFirstHookTraceProcessHelper$", "-test.timeout=22s") // #nosec G204 -- Fixed test-binary subprocess and inert role only.
			command.Env = apkFirstHookTraceTestEnvironment(mode)
			output, err := command.CombinedOutput()
			if err != nil || !bytes.Contains(output, []byte("first-hook-trace-verified "+mode+"\n")) || !bytes.Contains(output, []byte("first-hook-keeper-topology-verified "+mode+"\n")) {
				t.Fatalf("original trace scenario failed: %v: %s", err, output)
			}
			t.Logf("inert original trace result: %s", output)
		})
	}
}

func TestAPKRemovalFirstHookTraceProcessHelper(t *testing.T) {
	if os.Getenv("SYSWARDEN_TEST_FIRST_HOOK_TRACE_ROLE") == "" {
		return
	}
	if os.Getenv("SYSWARDEN_TEST_FIRST_HOOK_TRACE_ROLE") == "keeper" {
		apkFirstHookTraceTestKeeper(t)
		return
	}
	if os.Getenv("SYSWARDEN_TEST_FIRST_HOOK_TRACE_ROLE") != "supervisor" {
		t.Fatal("unsupported inert first-hook trace role")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	var subreaper int32
	if err := unix.Prctl(unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&subreaper)), 0, 0, 0); err != nil || subreaper != 0 { // #nosec G103 -- PR_GET_CHILD_SUBREAPER writes a 32-bit result into this live stack variable during the synchronous call.
		t.Fatal("inert supervisor must leave adoption to its separate original keeper", subreaper, err)
	}
	mode := os.Getenv("SYSWARDEN_TEST_FIRST_HOOK_TRACE_MODE")
	var refusalSocket *os.File
	if mode == "wrong-command" {
		refusalSocket = apkFirstHookTestInheritedControl(t)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	host := t.TempDir()
	gate := apkFirstHookTraceTestPublishGate(t)
	if err := os.MkdirAll(filepath.Join(host, "lib/apk/db"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, "lib/apk/db/lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	helperPath, helperMode := self, "hold"
	switch mode {
	case "helper-exit":
		helperMode = "exit"
	case "wrong-command":
		helperMode = "forbidden"
	case "foreign-birth", "second-exec":
		helperMode = mode
	case "wrong-exec":
		helperDirectory := t.TempDir()
		helperPath = filepath.Join(helperDirectory, "inert-wrong-image")
		if err := writeSystemTestFileAt(helperDirectory, "inert-wrong-image", apkFirstHookTraceTestELF("", "", "", "wrong-image"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	imageDirectory := t.TempDir()
	if err := writeSystemTestFileAt(imageDirectory, "inert-native", apkFirstHookTraceTestELF(host, helperPath, helperMode, mode), 0700); err != nil {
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
	b := &apkRemovalFamilyLockBoundary{host: host, named: named, nativeImage: identity, selected: "syswarden-base", boot: boot, supervisor: parent, readable: map[string]nativeActivationRuntimeFile{}, absent: map[string]bool{}, opened: map[int]apkRemovalNativeOpenedInput{}, rootFD: -1, lockFD: -1}
	b.owner = b
	if err := b.prepareLaunchIO(ctx); err != nil {
		t.Fatal(err)
	}
	// Reuse the established inert native bootstrap. It installs the actual
	// original family containment and execs this synthetic AMD64 image with
	// the unchanged guarded argument profile.
	family, err := startAPKRemovalLockBoundaryTestFamily(t, ctx, b, image, "held")
	if err != nil {
		t.Fatal(err)
	}
	var stop *apkRemovalFamilyLockStop
	defer func() {
		cleanup, finish := context.WithTimeout(context.Background(), 6*time.Second)
		defer finish()
		final := family.Close(cleanup)
		if raw, err := json.Marshal(final.Record); err != nil {
			t.Error(err)
		} else {
			_, _ = fmt.Fprintln(os.Stdout, "first-hook-family-record", string(raw))
		}
		if !final.Record.CleanupComplete || !final.Record.OriginalGroupsReaped || !final.Record.WaitChildrenExhausted {
			t.Error("inert first-hook family cleanup incomplete", final.Err)
		}
		raw, err := b.diagnostics.readSnapshot(cleanup)
		if err != nil || bytes.ContainsAny(raw, "XN") {
			t.Error("refused helper or post-wait native sentinel executed", string(raw), err)
		}
		if mode == "second-exec" && t.Failed() && len(raw) <= 256 {
			t.Logf("inert helper diagnostics: %q", raw)
		}
		if stop != nil {
			if err := stop.CloseAfterReaping(cleanup); err != nil {
				t.Error(err)
			}
		}
		if err := b.CloseAfterReaping(cleanup); err != nil {
			t.Error(err)
		}
	}()
	stop, err = family.AwaitNativeLockStop(ctx)
	if err != nil || stop == nil {
		t.Fatal("synthetic native did not reach its actual original flock stop", err)
	}
	if err := unix.Flock(int(named.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("original native does not hold the actual temporary lock", err)
	}
	plan := &apkRemovalBarrierPlan{Supervisor: parent, Native: stop.native, Helper: parent.Executable, Gate: gate}
	originalRoot, err := os.Stat("/")
	if err != nil {
		t.Fatal(err)
	}
	plan.Hooks.Entries = []apkTransitionHostEntry{{Path: ".", Identity: apkTransitionStat(originalRoot.Sys().(*syscall.Stat_t))}}
	if mode == "replaced-gate" {
		path := "/" + apkRemovalFirstHookGateArgument
		if err := os.WriteFile(path+".replacement", gate.Content, 0755); err != nil { // #nosec G306 -- This inert replacement must match the executable mode on the original isolated APK hook mount.
			t.Fatal(err)
		}
		if err := os.Rename(path+".replacement", path); err != nil {
			t.Fatal(err)
		}
	}
	phase, helper, err := family.firstHookPhase(ctx, stop, nil, plan)
	if err != nil || phase == nil || helper.PID != 0 || phase.owner != phase || phase.stop != stop || !stop.state.advanced.Load() {
		t.Fatal("actual original stop was not consumed into its trace phase", err)
	}
	if mode == "consumed-stop" {
		short, finish := context.WithTimeout(ctx, time.Second)
		reused, err := family.originalNativeLockStop(short, stop)
		alive := short.Err()
		finish()
		if reused != nil || err == nil || alive != nil || !strings.Contains(err.Error(), "already been consumed") {
			t.Fatal("consumed stop did not refuse before waiting for a deadline", reused, err, alive)
		}
		observed, helper, err := family.firstHookPhase(ctx, stop, phase, nil)
		if err != nil || observed != phase || helper.PID != 0 {
			t.Fatal("refused old-stop reuse damaged or replaced the actual live phase", err)
		}
	}
	var rejected string
	switch mode {
	case "copied-stop":
		copy := *stop
		_, _, err = family.firstHookPhase(ctx, &copy, phase, nil)
		rejected = "differs from original stop ownership"
	case "copied-phase":
		copy := *phase
		_, _, err = family.firstHookPhase(ctx, stop, &copy, nil)
		rejected = "cannot adopt another phase"
	case "foreign-phase":
		foreign := &apkRemovalFirstHookTrace{stop: stop, advanced: true}
		foreign.owner = foreign
		_, _, err = family.firstHookPhase(ctx, stop, foreign, nil)
		rejected = "cannot adopt another phase"
	case "second-advance":
		_, _, err = family.firstHookPhase(ctx, stop, nil, plan)
		rejected = "one-shot only"
	}
	if rejected != "" {
		if err == nil || !strings.Contains(err.Error(), rejected) {
			t.Fatal("foreign phase request was not refused by the actual tracer", rejected, err)
		}
	} else {
		if mode == "wrong-command" {
			apkFirstHookTestServeEarlyRefusal(t, ctx, stop, b.input, refusalSocket)
		} else if n, err := b.input.write.Write([]byte{'G'}); err != nil || n != 1 {
			t.Fatal("inert native release failed", err)
		}
		if mode == "held" || mode == "consumed-stop" || mode == "second-birth" {
			for {
				raw, err := b.diagnostics.readSnapshot(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(raw, []byte("H")) {
					break
				}
				select {
				case <-family.done:
					t.Fatal("actual helper did not reach its inert blocking point", family.final.Err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Millisecond):
				}
			}
			observed, helper, err := family.firstHookPhase(ctx, stop, phase, nil)
			if err != nil || observed != phase || helper.PID <= 1 || helper.ParentPID != stop.native.PID || helper.Executable != parent.Executable {
				t.Fatal("real original helper did not match the consumed tracer phase", err)
			}
			joined, err := family.Join(ctx, stop.native, helper)
			if err != nil {
				t.Fatal("actual native/helper original handles did not join", err)
			}
			if err := joined.Close(); err != nil {
				t.Fatal(err)
			}
			if mode == "second-birth" {
				if n, err := b.input.write.Write([]byte{'S'}); err != nil || n != 1 {
					t.Fatal("inert second-birth release failed", err)
				}
			}
		}
	}
	if mode != "held" && mode != "consumed-stop" {
		select {
		case <-family.done:
		case <-ctx.Done():
			t.Fatal("actual trace refusal failed to close its original family", ctx.Err())
		}
		if family.final.Err == nil {
			t.Fatal("invalid first-hook generation ended without refusal")
		}
		if rejected == "" {
			switch mode {
			case "wrong-cwd":
				rejected = "working directory differs"
			case "replaced-gate":
				rejected = "differs from the original published inode"
			case "absolute-gate":
				rejected = "exec arguments differ"
			case "helper-extra-descriptor":
				rejected = "inherited an unexpected descriptor"
			case "wrong-exec":
				rejected = "exec differs from original signed helper image"
			case "wrong-command":
				rejected = "exec arguments differ from the exact original interpreter entry"
			case "second-birth", "foreign-birth":
				rejected = "unexpected child before resume"
			case "second-exec":
				rejected = "exec is not the one original native child"
			case "helper-exit", "native-exit":
				rejected = "exited before controlled family abort"
			}
			if rejected == "" || !strings.Contains(family.final.Err.Error(), rejected) {
				t.Fatal("refusal did not come from the required actual trace boundary", mode, family.final.Err)
			}
		}
	}
	_, _ = fmt.Fprintln(os.Stdout, "first-hook-trace-verified", mode)
}

// This keeper owns one actual supervisor command and no other child-producing
// goroutine. It constructs only the original closure owner around inert test
// processes. No signed source, production role bootstrap or APK authority is
// synthesized. The supervisor itself drives refusal or controlled trace close,
// so abortAttempted avoids sending a fictional control packet. The real
// AbortAndRetain implementation still owns its exact grace, adopted-child
// draining, command wait and final ECHILD proof.
func apkFirstHookTraceTestKeeper(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	mode := os.Getenv("SYSWARDEN_TEST_FIRST_HOOK_TRACE_MODE")
	command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalFirstHookTraceProcessHelper$", "-test.timeout=20s") // #nosec G204 -- Fixed inert test supervisor under its actual dedicated keeper.
	command.Env = apkFirstHookTraceTestEnvironment(mode)
	apkFirstHookTraceTestMountNamespace(t, command)
	for index, value := range command.Env {
		if strings.HasPrefix(value, "SYSWARDEN_TEST_FIRST_HOOK_TRACE_ROLE=") {
			command.Env[index] = "SYSWARDEN_TEST_FIRST_HOOK_TRACE_ROLE=supervisor"
		}
	}
	var socket, childSocket *os.File
	if mode == "wrong-command" {
		socket, childSocket = apkFirstHookTestControlForSupervisor(t, command)
	}
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	if childSocket != nil {
		if err := childSocket.Close(); err != nil {
			t.Error(err)
		}
	}
	fd, openErr := unix.PidfdOpen(command.Process.Pid, 0)
	launch := &apkRemovalKeeperSupervisorLaunch{command: command, done: make(chan struct{}), supervisor: apkNativeProcess{PID: command.Process.Pid}}
	launch.source = &apkRemovalLaunchSource{launch: launch}
	launch.state = &apkRemovalKeeperSupervisorLaunchState{owner: launch, command: command, process: command.Process,
		threadLocked: true, ownerTID: unix.Gettid(), abortAttempted: true}
	go func() {
		launch.waitErr = command.Wait()
		close(launch.done)
	}()
	if openErr != nil {
		_ = command.Process.Kill()
		select {
		case <-launch.done:
		case <-ctx.Done():
		}
		t.Fatal(openErr)
	}
	launch.supervisorHandle = os.NewFile(uintptr(fd), "inert-original-keeper-supervisor")
	defer launch.supervisorHandle.Close()
	if socket != nil {
		if err := apkFirstHookTestAwaitEarlyRefusal(t, ctx, launch, socket); err != nil {
			t.Error(err)
		}
	}
	closeErr := launch.AbortAndRetain(ctx)
	select {
	case <-launch.done:
	case <-ctx.Done():
		_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
		t.Fatal("inert keeper did not complete its original command wait", closeErr, ctx.Err())
	}
	_, _ = os.Stdout.Write(output.Bytes())
	if closeErr != nil || !launch.state.childrenReaped || launch.waitErr != nil {
		t.Fatal("actual keeper close did not discharge its original topology", closeErr, launch.waitErr, launch.state.childrenReaped)
	}
	dead, err := apkRemovalOriginalProcessReaped(t.Context(), launch.supervisorHandle)
	if err != nil || !dead {
		t.Fatal("keeper lost original supervisor reaping proof", dead, err)
	}
	var status unix.WaitStatus
	pid, waitErr := unix.Wait4(-1, &status, unix.WNOHANG, nil)
	if pid != -1 || !errors.Is(waitErr, unix.ECHILD) {
		t.Fatal("keeper retained an adopted child after original closure", pid, status, waitErr)
	}
	var record apkRemovalFamilyRecord
	count := 0
	for _, line := range bytes.Split(output.Bytes(), []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte("first-hook-family-record ")) {
			count++
			if err := json.Unmarshal(bytes.TrimPrefix(line, []byte("first-hook-family-record ")), &record); err != nil {
				t.Fatal(err)
			}
		}
	}
	if count != 1 || !record.CleanupComplete || !record.OriginalGroupsReaped || !record.WaitChildrenExhausted {
		t.Fatal("keeper result lacks the actual complete supervisor family record", count, record)
	}
	_, _ = fmt.Fprintln(os.Stdout, "first-hook-keeper-topology-verified", mode)
}

// Fixed AMD64 instructions provide the temporary flock, a supervisor-controlled
// read, real fork/exec/wait and forbidden sentinels. There is no compiler, shell,
// package manager, filesystem mutation after the lock or external command.
func apkFirstHookTraceTestELF(host, helperPath, helperMode, mode string) []byte {
	var code []byte
	type fixup struct {
		at    int
		label string
	}
	var fixups []fixup
	labels := map[string]int{}
	emit := func(raw ...byte) { code = append(code, raw...) }
	imm := func(op []byte, value uint32) {
		emit(op...)
		var raw [4]byte
		binary.LittleEndian.PutUint32(raw[:], value)
		emit(raw[:]...)
	}
	ref := func(op []byte, label string) {
		emit(op...)
		fixups = append(fixups, fixup{len(code), label})
		emit(0, 0, 0, 0)
	}
	label := func(name string) { labels[name] = len(code) }
	write := func(name string) {
		imm([]byte{0xb8}, unix.SYS_WRITE)
		imm([]byte{0xbf}, 1)
		ref([]byte{0x48, 0x8d, 0x35}, name)
		imm([]byte{0xba}, 1)
		emit(0x0f, 0x05)
	}
	exit := func() {
		imm([]byte{0xb8}, unix.SYS_EXIT)
		emit(0x31, 0xff, 0x0f, 0x05)
	}
	readGate := func() {
		// A private stack byte needs no writable ELF mapping.
		emit(0x48, 0x83, 0xec, 0x10)
		imm([]byte{0xb8}, unix.SYS_READ)
		emit(0x31, 0xff, 0x48, 0x89, 0xe6)
		imm([]byte{0xba}, 1)
		emit(0x0f, 0x05, 0x48, 0x83, 0xc4, 0x10)
	}
	if mode == "wrong-image" {
		write("forbidden")
		exit()
	} else {
		imm([]byte{0xb8}, unix.SYS_OPENAT)
		imm([]byte{0x48, 0xc7, 0xc7}, 0xffffff9c)
		ref([]byte{0x48, 0x8d, 0x35}, "root")
		imm([]byte{0xba}, unix.O_DIRECTORY|unix.O_CLOEXEC)
		emit(0x45, 0x31, 0xd2, 0x0f, 0x05, 0x49, 0x89, 0xc4)
		imm([]byte{0xb8}, unix.SYS_OPENAT)
		emit(0x4c, 0x89, 0xe7)
		ref([]byte{0x48, 0x8d, 0x35}, "lock")
		imm([]byte{0xba}, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC)
		imm([]byte{0x41, 0xba}, 0600)
		emit(0x0f, 0x05, 0x48, 0x89, 0xc7)
		imm([]byte{0xb8}, unix.SYS_FLOCK)
		imm([]byte{0xbe}, unix.LOCK_EX|unix.LOCK_NB)
		emit(0x0f, 0x05)
		readGate()
		if mode == "native-exit" {
			exit()
		}
		imm([]byte{0xb8}, unix.SYS_FORK)
		emit(0x0f, 0x05, 0x48, 0x85, 0xc0)
		ref([]byte{0x0f, 0x84}, "exec-child")
		ref([]byte{0x0f, 0x88}, "failed")
		emit(0x49, 0x89, 0xc5) // mov r13,rax: original child PID
		if mode == "second-birth" {
			readGate()
			imm([]byte{0xb8}, unix.SYS_FORK)
			emit(0x0f, 0x05, 0x48, 0x85, 0xc0)
			ref([]byte{0x0f, 0x84}, "failed")
		}
		imm([]byte{0xb8}, unix.SYS_WAIT4)
		emit(0x4c, 0x89, 0xef, 0x31, 0xf6, 0x31, 0xd2, 0x45, 0x31, 0xd2, 0x0f, 0x05)
		write("native-continued")
		exit()
		label("exec-child")
		if mode == "wrong-cwd" {
			// The retained synthetic database root is a private subdirectory.
			imm([]byte{0xb8}, unix.SYS_FCHDIR)
			emit(0x4c, 0x89, 0xe7, 0x0f, 0x05)
		}
		if mode == "helper-extra-descriptor" {
			// Only this inert child obtains a non-CLOEXEC alias of FD8.
			imm([]byte{0xb8}, unix.SYS_DUP2)
			imm([]byte{0xbf}, 8)
			imm([]byte{0xbe}, 25)
			emit(0x0f, 0x05)
		}
		imm([]byte{0xb8}, unix.SYS_EXECVE)
		ref([]byte{0x48, 0x8d, 0x3d}, "helper")
		ref([]byte{0x48, 0x8d, 0x35}, "argv")
		ref([]byte{0x48, 0x8d, 0x15}, "envp")
		emit(0x0f, 0x05)
		label("failed")
		write("forbidden")
		exit()
	}
	// Real script cases let Linux construct the interpreter argv. Refusal
	// cases deliberately exercise the exact checks before a helper runs.
	gateArg := apkRemovalFirstHookGateArgument
	argv := []string{"arg0", "arg1", "arg2", "arg3"}
	switch mode {
	case "absolute-gate":
		helperPath, gateArg = "/"+gateArg, "/"+gateArg
		argv = []string{"arg2", "arg3"}
	case "wrong-command", "wrong-exec", "wrong-cwd", "wrong-image":
	default:
		helperPath = gateArg
		argv = []string{"arg2", "arg3"}
	}
	helperCommand := "internal-apk-removal-first-hook"
	if mode == "wrong-command" {
		helperCommand = "internal-apk-removal-role"
	}
	for _, item := range []struct{ name, value string }{{"forbidden", "X"}, {"native-continued", "N"}, {"root", host}, {"lock", "lib/apk/db/lock"}, {"helper", helperPath}, {"arg0", fmt.Sprintf("/proc/%d/fd/3", os.Getpid())}, {"arg1", helperCommand}, {"arg2", gateArg}, {"arg3", "pre-commit"}, {"environment", "SYSWARDEN_TEST_FIRST_HOOK_TRACE_HELPER=" + helperMode}} {
		label(item.name)
		emit(append([]byte(item.value), 0)...)
	}
	for _, table := range []struct {
		name    string
		targets []string
	}{{"argv", argv}, {"envp", []string{"environment"}}} {
		label(table.name)
		for _, target := range table.targets {
			var raw [8]byte
			offset, ok := labels[target]
			if !ok || offset < 0 {
				panic("inert fixture table label is missing")
			}
			binary.LittleEndian.PutUint64(raw[:], 0x400078+uint64(offset))
			emit(raw[:]...)
		}
		emit(0, 0, 0, 0, 0, 0, 0, 0)
	}

	for _, fix := range fixups {
		target, ok := labels[fix.label]
		if !ok {
			panic("inert ELF fixup label is missing")
		}
		offset := target - fix.at - 4
		if offset < -(1<<31) || offset > 1<<31-1 {
			panic("fixture relocation outside signed 32-bit range")
		}
		if _, err := binary.Encode(code[fix.at:fix.at+4], binary.LittleEndian, int32(offset)); err != nil {
			panic(err)
		}
	}
	raw := make([]byte, 120+len(code))
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(raw[16:], 2)
	binary.LittleEndian.PutUint16(raw[18:], 62)
	binary.LittleEndian.PutUint32(raw[20:], 1)
	binary.LittleEndian.PutUint64(raw[24:], 0x400078)
	binary.LittleEndian.PutUint64(raw[32:], 64)
	binary.LittleEndian.PutUint16(raw[52:], 64)
	binary.LittleEndian.PutUint16(raw[54:], 56)
	binary.LittleEndian.PutUint16(raw[56:], 1)
	binary.LittleEndian.PutUint32(raw[64:], 1)
	binary.LittleEndian.PutUint32(raw[68:], 5)
	binary.LittleEndian.PutUint64(raw[80:], 0x400000)
	binary.LittleEndian.PutUint64(raw[88:], 0x400000)
	binary.LittleEndian.PutUint64(raw[96:], uint64(len(raw)))
	binary.LittleEndian.PutUint64(raw[104:], uint64(len(raw)))
	binary.LittleEndian.PutUint64(raw[112:], 4096)
	copy(raw[120:], code)
	return raw
}
