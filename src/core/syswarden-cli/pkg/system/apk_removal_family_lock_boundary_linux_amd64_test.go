//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This test-only dispatcher stands in for the signed CLI command table. All
// source/control/native/repository inheritance and authentication, containment,
// readiness, final exec and original ptrace observations use the real helpers.
func init() {
	if os.Getenv("SYSWARDEN_TEST_LOCK_BOUNDARY_ROLE") != "native" || !reflect.DeepEqual(os.Args, []string{"/proc/self/fd/5", "internal-apk-removal-role", "native-lock-stop"}) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := runAPKRemovalLockBoundaryTestNative(ctx); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(89)
	}
}

func runAPKRemovalLockBoundaryTestNative(ctx context.Context) error {
	// The anonymous native image must inherit only the explicit FD8 above
	// standard I/O, even when the bootstrap had a high, non-CLOEXEC alias.
	if err := unix.Dup3(7, 100, 0); err != nil {
		return err
	}
	switch os.Getenv("SYSWARDEN_TEST_LOCK_BOUNDARY_MODE") {
	case "diagnostic-foreign":
		foreign, err := newAPKRemovalDiagnostics(ctx)
		if err != nil {
			return err
		}
		if err := errors.Join(unix.Dup3(int(foreign.write.Fd()), 2, 0), foreign.CloseAfterReaping(ctx)); err != nil {
			return err
		}
	case "diagnostic-flags":
		fd, err := unix.Open("/proc/self/fd/2", unix.O_WRONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		if err := errors.Join(unix.Dup3(fd, 2, 0), unix.Close(fd)); err != nil {
			return err
		}
	}
	return runAPKRemovalNativeRoleProfile(ctx, apkRemovalNativeLockStopProfile)
}

func startAPKRemovalLockBoundaryTestFamily(t *testing.T, ctx context.Context, b *apkRemovalFamilyLockBoundary, image *os.File, mode string) (*apkRemovalFamilyController, error) {
	t.Helper()
	source, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	defer source.Close()
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		return nil, err
	}
	defer left.Close()
	defer right.Close()
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return nil, err
	}
	repositories := b.repositories
	if mode == "repositories-foreign-exec" {
		// Authenticate a valid but physically different object to the bootstrap.
		// Only the tracer's check against its retained original can detect it.
		repositories, err = newAPKRemovalEmptyRepositories(ctx, b.supervisor)
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() {
			if err := repositories.CloseAfterReaping(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	packet := apkRemovalNativeBootstrapPacket{Schema: apkRemovalLockedNativeBootstrapSchema, Parent: b.supervisor, Source: b.supervisor.Executable, Native: b.nativeImage, Selected: b.selected, Challenge: challenge, Profile: apkRemovalNativeLockStopProfile, Repository: &repositories.binding}
	raw, err := apkExecutionJSON(packet)
	if err != nil {
		return nil, err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, left, raw, nil); err != nil {
		return nil, err
	}
	command := exec.Command("/proc/self/fd/5", "internal-apk-removal-role", "native-lock-stop") // #nosec G204 -- Fixed descriptor and role in the test executable.
	command.Dir = "/"
	command.Env = apkLockBoundaryTestEnv("native", mode, "")
	bootstrap := &apkRemovalFamilyBootstrap{source: source, control: right, native: image, sourceIdentity: b.supervisor.Executable, nativeIdentity: b.nativeImage, parent: b.supervisor, input: b.input, profile: apkRemovalNativeLockStopProfile, repositories: repositories}
	return startAPKRemovalFamilyWithBoundary(ctx, command, b.diagnostics.write, bootstrap, b)
}

func TestAPKRemovalStoppedNativeProfileIsProspective(t *testing.T) {
	old, err := apkRemovalNativeArguments("syswarden-base")
	if err != nil || !reflect.DeepEqual(old, []string{"/sbin/apk", "--no-network", "--interactive", "-v", "del", "syswarden-base"}) {
		t.Fatal("original six-argument profile changed", err)
	}
	actual, err := apkRemovalStoppedNativeArguments("syswarden-base")
	if err != nil || !reflect.DeepEqual(actual, []string{"/sbin/apk", "--no-network", "--no-logfile", "--no-cache", "--repositories-file=/proc/self/fd/8", "--uvol-manager=none", "--interactive", "-v", "del", "syswarden-base"}) {
		t.Fatal("prospective argument profile differs", err)
	}
	if _, err := apkRemovalStoppedNativeArguments("foreign-package"); err == nil {
		t.Fatal("foreign selected identity admitted")
	}
}

func TestAPKRemovalNativeSyscallRequiresExactKernelLayout(t *testing.T) {
	raw := make([]byte, 88)
	raw[0] = unix.PTRACE_SYSCALL_INFO_ENTRY
	binary.LittleEndian.PutUint32(raw[4:8], unix.AUDIT_ARCH_X86_64)
	binary.LittleEndian.PutUint64(raw[24:32], unix.SYS_FLOCK)
	binary.LittleEndian.PutUint64(raw[32:40], 7)
	binary.LittleEndian.PutUint64(raw[40:48], unix.LOCK_EX|unix.LOCK_NB)
	entry, err := decodeAPKRemovalNativeSyscall(raw, 80)
	if err != nil || entry.Number != unix.SYS_FLOCK || entry.Arguments[0] != 7 || entry.Arguments[1] != 6 {
		t.Fatal("exact syscall entry refused", err)
	}
	for _, count := range []uintptr{0, 33, 79, 81, 89} {
		if _, err := decodeAPKRemovalNativeSyscall(raw, count); err == nil {
			t.Fatal("ambiguous syscall entry size admitted", count)
		}
	}
	raw[0] = unix.PTRACE_SYSCALL_INFO_EXIT
	for i := 24; i < len(raw); i++ {
		raw[i] = 0
	}
	if exit, err := decodeAPKRemovalNativeSyscall(raw, 33); err != nil || exit.Error || exit.Result != 0 {
		t.Fatal("exact successful syscall exit refused", err)
	}
	raw[32] = 2
	if _, err := decodeAPKRemovalNativeSyscall(raw, 33); err == nil {
		t.Fatal("ambiguous syscall exit flag admitted")
	}
	for _, number := range []uint64{unix.SYS_MKDIR, unix.SYS_SYMLINKAT, unix.SYS_RENAMEAT2, unix.SYS_UNLINKAT, unix.SYS_MOUNT, unix.SYS_CLONE, unix.SYS_FORK, unix.SYS_EXECVE, unix.SYS_SENDMSG, unix.SYS_OPENAT2, unix.SYS_IO_URING_SETUP} {
		if err := apkRemovalNativeScalarSyscall(apkRemovalNativeSyscall{Number: number}); err == nil {
			t.Fatal("unreviewed pre-lock mutator admitted", number)
		}
	}
}

func apkLockBoundaryTestEnv(role, mode, native string) []string {
	var env []string
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, "SYSWARDEN_TEST_LOCK_BOUNDARY_") {
			env = append(env, item)
		}
	}
	return append(env, "SYSWARDEN_TEST_LOCK_BOUNDARY_ROLE="+role, "SYSWARDEN_TEST_LOCK_BOUNDARY_MODE="+mode, "SYSWARDEN_TEST_LOCK_BOUNDARY_NATIVE="+native)
}

// These actual-process checks use an explicitly synthetic, inert AMD64 ELF.
// No APK, package database, installed state or production origin is admitted.
func TestAPKRemovalOriginalNativeLockStopAndAbort(t *testing.T) {
	if !apkRemovalRepositoryTestRoot(t) {
		return
	}
	for _, mode := range []string{"held", "repositories-foreign-exec", "repositories-close", "busy", "mutator", "largefile", "largefile-read-write", "largefile-read-create", "largefile-read-unknown", "largefile-root-write", "largefile-root-create", "largefile-root-unknown", "largefile-root-missing", "largefile-lock-write", "largefile-lock-no-create", "largefile-lock-unknown", "largefile-lock-missing", "largefile-lock-mode", "diagnostic", "diagnostic-limit", "diagnostic-overflow", "diagnostic-oversized", "diagnostic-foreign", "diagnostic-flags", "diagnostic-signal", "signal-later-user", "signal-later-tkill"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, self, "-test.run=^TestAPKRemovalLockBoundaryProcessHelper$", "-test.timeout=22s") // #nosec G204 -- Fixed disposable test-binary role, no package execution.
			command.Env = apkLockBoundaryTestEnv("supervisor", mode, "")
			output, err := command.CombinedOutput()
			t.Logf("synthetic boundary output: %s", output)
			if err != nil || !bytes.Contains(output, []byte("lock-boundary-verified\n")) {
				t.Fatalf("synthetic original native boundary failed: %v: %s", err, output)
			}
		})
	}
}

func TestAPKRemovalLockBoundaryProcessHelper(t *testing.T) {
	role := os.Getenv("SYSWARDEN_TEST_LOCK_BOUNDARY_ROLE")
	if role == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	if role != "supervisor" {
		t.Fatal("unsupported synthetic boundary role")
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	host := t.TempDir()
	if err := os.MkdirAll(filepath.Join(host, "lib/apk/db"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, "lib/apk/db/lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	mode := os.Getenv("SYSWARDEN_TEST_LOCK_BOUNDARY_MODE")
	imageDirectory := t.TempDir()
	nativePath := filepath.Join(imageDirectory, "synthetic-native")
	profile := apkLockBoundaryTestProfile(nativePath, mode)
	if err := writeSystemTestFileAt(imageDirectory, "synthetic-native", apkLockBoundaryTestELFProfile(host, mode == "mutator", profile), 0700); err != nil {
		t.Fatal(err)
	}
	image, err := os.OpenInRoot(imageDirectory, "synthetic-native")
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
	if mode == "busy" {
		conflict, err := openAPKDatabaseLock(ctx, host, &named.proposal, true)
		if err != nil {
			t.Fatal(err)
		}
		defer conflict.Close()
	}
	b := &apkRemovalFamilyLockBoundary{host: host, named: named, nativeImage: identity, selected: "syswarden-base", boot: boot, supervisor: parent, readable: map[string]nativeActivationRuntimeFile{}, absent: map[string]bool{}, opened: map[int]apkRemovalNativeOpenedInput{}, rootFD: -1, lockFD: -1}
	b.owner = b
	if profile.input != "" {
		b.readable[profile.input] = identity
	}
	if err := b.prepareLaunchIO(ctx); err != nil {
		t.Fatal(err)
	}
	family, err := startAPKRemovalLockBoundaryTestFamily(t, ctx, b, image, mode)
	if err != nil {
		t.Fatal(err)
	}
	var stop *apkRemovalFamilyLockStop
	defer func() {
		cleanup, finish := context.WithTimeout(context.Background(), 6*time.Second)
		defer finish()
		final := family.Close(cleanup)
		disposals := 0
		for _, event := range final.Record.Events {
			if event.Kind == "native-bootstrap-sigurg-disposed" {
				disposals++
				if event.TID != final.Record.Root || event.Status != uint32(unix.SIGURG)<<8|0x7f || event.Message != 1 {
					t.Error("bootstrap signal disposal lost its exact original event")
				}
			}
		}
		if disposals > 1 {
			t.Error("bootstrap signal was disposed more than once")
		}
		_, _ = fmt.Fprintf(os.Stdout, "actual-original-bootstrap-sigurg-disposals=%d\n", disposals)
		var refused *apkRemovalNativeWaitRefusal
		if errors.As(final.Err, &refused) {
			observed := refused.observationCopy()
			t.Logf("native trace refusal: status=%#x signal=%d event=%d tid=%d sequence=%d", observed.Status, observed.Signal, observed.Event, observed.TID, observed.Sequence)
			t.Logf("native trace refusal context: %+v", observed)
			if profile.diagnosticSignalLoop {
				wantCode := int32(0)
				if mode == "signal-later-tkill" {
					wantCode = -6
				}
				if observed.Signal != int(unix.SIGURG) || observed.Sequence <= 1 || !observed.SignalInfo.Available || observed.SignalInfo.Code != wantCode || int64(observed.SignalInfo.SenderPID) != int64(os.Getpid()) || observed.SignalInfo.SenderUID != systemTestIdentityValue(t, "real UID", os.Getuid()) || observed.Registers.RIP == observed.ExecSignals.Registers.RIP {
					t.Error("later foreign signal lost its actual kernel provenance")
				}
			}
			if mode == "diagnostic-signal" && (observed.Signal != int(unix.SIGILL) || observed.Event != 0 || observed.TID != final.Record.Root) {
				t.Error("synthetic illegal instruction lost its actual original trace stop")
			}
			if mode == "diagnostic-signal" && (!observed.ExecSignals.Available || observed.ExecSignals.TID != final.Record.Root || !observed.ExecSignals.Registers.Available || observed.ExecSignals.Registers.RIP != 0x400078 || !observed.SignalInfo.Available || observed.SignalInfo.Signal != int32(unix.SIGILL) || observed.SignalInfo.Code != 2 || observed.SignalInfo.SenderDefined || !observed.Registers.Available || observed.Registers.RIP != 0x400078) {
				t.Error("actual UD2 wait lost exact kernel siginfo, entry instruction or exec mask observation")
			}
		} else if mode == "diagnostic-signal" || profile.diagnosticSignalLoop {
			t.Error("synthetic signal refusal lost its typed private observation", final.Err)
		}
		if !final.Record.CleanupComplete || !final.Record.OriginalGroupsReaped || !final.Record.WaitChildrenExhausted {
			t.Error("synthetic original family cleanup incomplete", final.Err)
		}
		if stop != nil {
			if err := stop.CloseAfterReaping(cleanup); err != nil {
				t.Error(err)
			}
		}
		{
			raw, err := b.diagnostics.readSnapshot(cleanup)
			want := int(profile.diagnosticBytes) * 2
			if mode == "diagnostic-oversized" || mode == "diagnostic-foreign" || mode == "diagnostic-flags" || mode == "diagnostic-signal" {
				want = 0
			}
			if err != nil || !bytes.Equal(raw, bytes.Repeat([]byte{'d'}, want)) {
				t.Error("anonymous diagnostic prefix changed or post-lock marker escaped", len(raw), want, err)
			}
		}
		if err := b.CloseAfterReaping(cleanup); err != nil {
			t.Error(err)
		}
		if _, err := os.Lstat(filepath.Join(host, "must-not-exist")); !errors.Is(err, os.ErrNotExist) {
			t.Error("pre-lock syscall mutation escaped the entry boundary", err)
		}
	}()
	if profile.diagnosticSignalLoop {
		// Observe actual new-image output before sending from the supervisor.
		// The inert native image then spins without another syscall or write.
		for {
			info, e := b.diagnostics.read.Stat()
			if e != nil {
				t.Fatal(e)
			}
			if info.Size() == int64(profile.diagnosticBytes)*2 {
				break
			}
			select {
			case <-family.done:
				t.Fatal("native ended before foreign signal injection", family.final.Err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(time.Millisecond):
			}
		}
		var e error
		if mode == "signal-later-tkill" {
			e = unix.Tgkill(family.PID, family.PID, unix.SIGURG)
		} else {
			e = unix.Kill(family.PID, unix.SIGURG)
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	stop, err = family.AwaitNativeLockStop(ctx)
	if mode == "held" || mode == "largefile" || mode == "diagnostic" || mode == "diagnostic-limit" {
		if err != nil || stop == nil {
			t.Fatal("original successful-flock stop was not retained", err)
		}
		if stop.repositories != b.repositories.binding || stop.descriptor == 8 {
			t.Fatal("retained flock stop did not bind the original separate repositories descriptor")
		}
		if err := checkAPKRemovalProcessRepositories(ctx, stop.native.PID, int(stop.handle.Fd()), stop.repositories); err != nil {
			t.Fatal(err)
		}
		if _, err := readAPKRemovalKeeperStopProc(stop.native.PID, "fdinfo/100", 4096); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unrelated bootstrap descriptor survived the final guarded exec", err)
		}
		if err := unix.Flock(int(named.file.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatal("held stop lacks actual native flock exclusion", err)
		}
	} else if err == nil || stop != nil {
		t.Fatal("unadmitted native phase reached a successful lock stop")
	}
	if profile.refusal != "" {
		if err == nil || !strings.Contains(err.Error(), profile.refusal) {
			t.Fatal("unsafe native variant was not refused by its original entry guard", err)
		}
		if strings.HasPrefix(mode, "largefile-read-") {
			var refused *apkRemovalNativeOpenRefusal
			if !errors.As(err, &refused) || refused.observationCopy().Flags != uint64(profile.inputFlags) {
				t.Fatal("ABI normalization lost the original raw refused flags", err)
			}
		}
	}
	_, _ = os.Stdout.WriteString("lock-boundary-verified\n")
}

func apkLockBoundaryTestImage(t *testing.T, file *os.File) nativeActivationRuntimeFile {
	t.Helper()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return nativeActivationRuntimeFile{Identity: apkTransitionStat(info.Sys().(*syscall.Stat_t)), SHA256: apkTransitionDigest(raw)}
}

type apkLockBoundaryTestOpenProfile struct {
	input                                      string
	inputFlags, rootFlags, lockFlags, lockMode uint32
	refusal                                    string
	diagnosticBytes                            uint32
	diagnosticOverflow                         bool
	diagnosticSignal                           bool
	diagnosticSignalLoop                       bool
	closeRepositories                          bool
}

func apkLockBoundaryTestProfile(input, mode string) apkLockBoundaryTestOpenProfile {
	p := apkLockBoundaryTestOpenProfile{rootFlags: unix.O_DIRECTORY | unix.O_CLOEXEC, lockFlags: unix.O_RDWR | unix.O_CREAT | unix.O_CLOEXEC, lockMode: 0600}
	switch mode {
	case "repositories-foreign-exec":
		p.refusal = "APK inherited repositories descriptor differs from the original sealed object"
	case "repositories-close":
		p.closeRepositories = true
		p.refusal = "APK pre-lock descriptor has no original admitted open"
	case "diagnostic":
		p.diagnosticBytes = 16
	case "diagnostic-foreign", "diagnostic-flags":
		p.diagnosticBytes = 16
		p.refusal = "APK anonymous output lost its original inode or append-only descriptor"
	case "signal-later-user", "signal-later-tkill":
		p.diagnosticBytes, p.diagnosticSignalLoop = 16, true
		p.refusal = "APK native pre-lock trace received an unreviewed signal, birth, exec or exit"
	case "diagnostic-signal":
		p.diagnosticBytes, p.diagnosticSignal = 16, true
		p.refusal = "APK native pre-lock trace received an unreviewed signal, birth, exec or exit"
	case "diagnostic-limit", "diagnostic-overflow":
		p.diagnosticBytes = apkRemovalDiagnosticsLimit / 2
		p.diagnosticOverflow = mode == "diagnostic-overflow"
		if p.diagnosticOverflow {
			p.refusal = "APK pre-lock diagnostic write would exceed the original sink budget"
		}
	case "diagnostic-oversized":
		p.diagnosticBytes = apkRemovalDiagnosticsLimit + 1
		p.refusal = "APK pre-lock diagnostic write exceeds its total bound"
	}
	if !strings.HasPrefix(mode, "largefile") {
		return p
	}
	p.input, p.inputFlags = input, unix.O_RDONLY|unix.O_CLOEXEC|0100000
	p.rootFlags |= 0100000
	p.lockFlags |= 0100000
	switch mode {
	case "largefile-read-write":
		p.inputFlags |= unix.O_WRONLY
	case "largefile-read-create":
		p.inputFlags |= unix.O_CREAT
	case "largefile-read-unknown":
		p.inputFlags |= 1 << 31
	case "largefile-root-write":
		p.rootFlags |= unix.O_WRONLY
	case "largefile-root-create":
		p.rootFlags |= unix.O_CREAT
	case "largefile-root-unknown":
		p.rootFlags |= 1 << 31
	case "largefile-root-missing":
		p.rootFlags &^= unix.O_CLOEXEC
	case "largefile-lock-write":
		p.lockFlags = p.lockFlags&^uint32(unix.O_ACCMODE) | unix.O_WRONLY
	case "largefile-lock-no-create":
		p.lockFlags &^= unix.O_CREAT
	case "largefile-lock-unknown":
		p.lockFlags |= 1 << 31
	case "largefile-lock-missing":
		p.lockFlags &^= unix.O_CLOEXEC
	case "largefile-lock-mode":
		p.lockMode = 0644
	}
	switch {
	case strings.HasPrefix(mode, "largefile-read-"):
		p.refusal = "APK pre-lock open requests unadmitted write or namespace effects"
	case strings.HasPrefix(mode, "largefile-root-"):
		p.refusal = "APK native root open differs from the original fixed transition"
	case strings.HasPrefix(mode, "largefile-lock-"):
		p.refusal = "APK native lock open differs from the original fixed transition"
	}
	return p
}

func apkLockBoundaryTestELFProfile(host string, mutate bool, profile apkLockBoundaryTestOpenProfile) []byte {
	var code []byte
	type fixup struct {
		at   int
		text string
	}
	var fixups []fixup
	emit := func(raw ...byte) { code = append(code, raw...) }
	imm := func(op []byte, value uint32) {
		code = append(code, op...)
		var raw [4]byte
		binary.LittleEndian.PutUint32(raw[:], value)
		code = append(code, raw[:]...)
	}
	path := func(text string) {
		emit(0x48, 0x8d, 0x35) // lea rsi,[rip+disp32]
		fixups = append(fixups, fixup{len(code), text})
		emit(0, 0, 0, 0)
	}
	if profile.closeRepositories {
		imm([]byte{0xb8}, unix.SYS_CLOSE)
		imm([]byte{0xbf}, 8)
		emit(0x0f, 0x05)
	}
	if profile.diagnosticSignal {
		emit(0x0f, 0x0b) // ud2: deterministic actual SIGILL before any write
	}
	if profile.diagnosticBytes != 0 {
		// Real metadata and terminal-query syscalls must reach the kernel on
		// the original anonymous output. Refuse any unexpected kernel result.
		expect := func(result uint32) {
			imm([]byte{0x48, 0x3d}, result) // cmp rax, sign-extended imm32
			emit(0x74, 12)                  // je past fixed failure exit
			imm([]byte{0xb8}, unix.SYS_EXIT)
			imm([]byte{0xbf}, 91)
			emit(0x0f, 0x05)
		}
		emit(0x48, 0x81, 0xec, 0, 1, 0, 0) // sub rsp,256
		for _, fd := range []uint32{1, 2} {
			imm([]byte{0xb8}, unix.SYS_FSTAT)
			imm([]byte{0xbf}, fd)
			emit(0x48, 0x89, 0xe6, 0x0f, 0x05) // mov rsi,rsp; syscall
			expect(0)
			for _, query := range []uint32{unix.TCGETS, unix.TIOCGWINSZ} {
				imm([]byte{0xb8}, unix.SYS_IOCTL)
				imm([]byte{0xbf}, fd)
				imm([]byte{0xbe}, query)
				emit(0x48, 0x89, 0xe2, 0x0f, 0x05) // mov rdx,rsp; syscall
				expect(uint32(0xffffffe7))         // -ENOTTY on a memfd
			}
		}
		for _, fd := range []uint32{1, 2} {
			imm([]byte{0xb8}, unix.SYS_WRITE)
			imm([]byte{0xbf}, fd)
			path(strings.Repeat("d", int(profile.diagnosticBytes)))
			imm([]byte{0xba}, profile.diagnosticBytes)
			emit(0x0f, 0x05)
			expect(profile.diagnosticBytes)
		}
		if profile.diagnosticOverflow {
			imm([]byte{0xb8}, unix.SYS_WRITE)
			imm([]byte{0xbf}, 1)
			path("x")
			imm([]byte{0xba}, 1)
			emit(0x0f, 0x05)
		}
	}
	if profile.diagnosticSignalLoop {
		emit(0xeb, 0xfe) // Stay after actual native output until a foreign signal arrives.
	}
	if profile.input != "" {
		// Match the observed loader SYS_OPEN, then use SYS_OPENAT for the
		// original root and lock transitions below.
		imm([]byte{0xb8}, unix.SYS_OPEN)
		path(profile.input + "\x00")
		emit(0x48, 0x89, 0xf7) // mov rdi,rsi
		imm([]byte{0xbe}, profile.inputFlags)
		imm([]byte{0xba}, 0600)
		emit(0x0f, 0x05, 0x48, 0x89, 0xc7) // syscall; mov rdi,rax
		imm([]byte{0xb8}, unix.SYS_CLOSE)
		emit(0x0f, 0x05)
	}
	imm([]byte{0xb8}, unix.SYS_OPENAT)
	imm([]byte{0x48, 0xc7, 0xc7}, 0xffffff9c)
	path(host + "\x00")
	imm([]byte{0xba}, profile.rootFlags)
	emit(0x45, 0x31, 0xd2, 0x0f, 0x05, 0x49, 0x89, 0xc4)
	if mutate {
		imm([]byte{0xb8}, unix.SYS_MKDIR)
		path(filepath.Join(host, "must-not-exist") + "\x00")
		emit(0x48, 0x89, 0xf7) // mov rdi,rsi
		imm([]byte{0xbe}, 0700)
		emit(0x0f, 0x05)
	}
	imm([]byte{0xb8}, unix.SYS_OPENAT)
	emit(0x4c, 0x89, 0xe7) // mov rdi,r12
	path("lib/apk/db/lock\x00")
	imm([]byte{0xba}, profile.lockFlags)
	imm([]byte{0x41, 0xba}, profile.lockMode)
	emit(0x0f, 0x05, 0x48, 0x89, 0xc7)
	imm([]byte{0xb8}, unix.SYS_FLOCK)
	imm([]byte{0xbe}, unix.LOCK_EX|unix.LOCK_NB)
	emit(0x0f, 0x05)
	imm([]byte{0xb8}, unix.SYS_WRITE)
	imm([]byte{0xbf}, 1)
	path("escaped\n")
	imm([]byte{0xba}, 8)
	emit(0x0f, 0x05)
	imm([]byte{0xb8}, unix.SYS_EXIT)
	emit(0x31, 0xff, 0x0f, 0x05)
	for _, fix := range fixups {
		distance := len(code) - fix.at - 4
		if distance < 0 || distance > 1<<31-1 {
			panic("fixture relocation outside signed 32-bit range")
		}
		binary.LittleEndian.PutUint32(code[fix.at:fix.at+4], uint32(distance))
		code = append(code, fix.text...)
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
