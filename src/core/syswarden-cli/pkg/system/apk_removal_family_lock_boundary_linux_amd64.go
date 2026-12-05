//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type apkRemovalNativeOpenedInput struct {
	path     string
	identity apkTransitionIdentity
	mount    uint64
	kind     string
}

// This private boundary is owned by the same locked tracer loop as the family.
// It grants no launch authority and has no resume operation. Startup custody is
// borrowed exclusively for this trace interval; the launcher retains its owner.
type apkRemovalFamilyLockBoundary struct {
	firstHook       *apkRemovalFirstHookTrace
	execSignals     apkRemovalNativeExecSignals
	bootstrapSignal *apkRemovalBootstrapSignal
	owner           *apkRemovalFamilyLockBoundary
	family          *apkRemovalFamilyController
	host            string
	named           *apkDatabaseLock
	arch            *os.File
	diagnostics     *apkRemovalDiagnostics
	repositories    *apkRemovalEmptyRepositories
	input           *apkRemovalConfirmationInput
	startup         *apkRemovalStartupCustody
	nativeImage     nativeActivationRuntimeFile
	selected        string
	boot            string
	supervisor      apkNativeProcess
	native          apkNativeProcess
	output          apkTransitionIdentity
	readable        map[string]nativeActivationRuntimeFile
	absent          map[string]bool
	opened          map[int]apkRemovalNativeOpenedInput
	entry           *apkRemovalNativeSyscall
	entryPath       string
	entryKind       string
	rootFD          int
	lockFD          int
	lockMount       uint64
	tracer          int
	sequence        uint64
	armed           bool
	execTail        bool
	held            bool
	claimed         bool
	closed          bool
	stop            *apkRemovalFamilyLockStop
}

func newAPKRemovalFamilyLockBoundary(ctx context.Context, host string, nativeImage nativeActivationRuntimeFile, selected string, startup *apkRemovalStartupCustody) (_ *apkRemovalFamilyLockBoundary, result error) {
	if ctx == nil || host != "/" || startup == nil || startup.loader == nil || startup.loader.root != host {
		return nil, errors.New("APK native lock boundary requires original production startup custody")
	}
	if _, err := apkRemovalStoppedNativeArguments(selected); err != nil {
		return nil, err
	}
	if err := startup.Revalidate(ctx); err != nil {
		return nil, err
	}
	if startup.loader.expected["/sbin/apk"] != nativeImage {
		return nil, errors.New("APK native lock boundary image differs from retained startup")
	}
	b := &apkRemovalFamilyLockBoundary{host: host, startup: startup, nativeImage: nativeImage, selected: selected, readable: map[string]nativeActivationRuntimeFile{}, absent: map[string]bool{}, opened: map[int]apkRemovalNativeOpenedInput{}, rootFD: -1, lockFD: -1}
	b.owner = b
	defer func() {
		if result != nil {
			if b.named != nil {
				result = errors.Join(result, b.named.Close())
			}
			if b.arch != nil {
				result = errors.Join(result, b.arch.Close())
			}
		}
	}()
	var err error
	b.supervisor, err = observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil {
		return nil, err
	}
	b.boot, err = observeAPKRemovalKeeperBoot()
	if err != nil {
		return nil, err
	}
	b.named, err = openAPKDatabaseLock(ctx, host, nil, false)
	if err != nil {
		return nil, err
	}
	for name, expected := range startup.loader.expected {
		b.readable[name] = expected
	}
	for _, edge := range startup.loader.edges {
		expected, ok := startup.loader.expected[edge.Canonical]
		if !ok {
			return nil, errors.New("APK native lock boundary has an unbound loader lookup")
		}
		b.readable[edge.Lookup] = expected
	}
	for name, absent := range startup.loader.absent {
		if absent {
			b.absent[name] = true
		}
	}
	parent := startup.loader.parents["/etc/apk"]
	if parent == nil {
		return nil, errors.New("APK pre-lock architecture source lacks its original protected parent")
	}
	b.arch, err = parent.root.OpenFile("arch", os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		b.absent["/etc/apk/arch"] = true
	} else if err != nil {
		return nil, err
	} else {
		info, err := b.arch.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0644 || info.Size() != 7 {
			return nil, errors.Join(errors.New("APK pre-lock architecture source is unsupported"), err)
		}
		raw, err := io.ReadAll(io.NewSectionReader(b.arch, 0, info.Size()))
		identity := apkTransitionStat(info.Sys().(*syscall.Stat_t))
		if err != nil || string(raw) != "x86_64\n" || int64(identity.UID) != int64(os.Geteuid()) || int64(identity.GID) != int64(os.Getegid()) || identity.Links != 1 {
			return nil, errors.Join(errors.New("APK pre-lock architecture differs from Linux AMD64"), err)
		}
		b.readable["/etc/apk/arch"] = nativeActivationRuntimeFile{Identity: identity, SHA256: apkTransitionDigest(raw)}
	}
	return b, nil
}

func (b *apkRemovalFamilyLockBoundary) bind(family *apkRemovalFamilyController, output *os.File) error {
	if b == nil || b.owner != b || b.family != nil || b.closed || family == nil || output == nil || b.named == nil || b.repositories == nil || b.repositories.family != nil {
		return errors.New("APK native lock boundary binding is one-shot")
	}
	info, err := output.Stat()
	if err != nil {
		return err
	}
	b.output = apkTransitionStat(info.Sys().(*syscall.Stat_t))
	wantLinks := uint64(1)
	if b.diagnostics != nil {
		if b.diagnostics.owner != b.diagnostics || b.diagnostics.family != nil || b.diagnostics.write != output || b.input == nil {
			return errors.New("APK anonymous launch output lost its original diagnostics owner")
		}
		if err := b.diagnostics.check(); err != nil {
			return err
		}
		wantLinks = 0
	}
	if b.output.Mode != unix.S_IFREG|0600 || b.output.Links != wantLinks || b.output.Size != 0 {
		return errors.New("APK native lock boundary output is not the original empty private sink")
	}
	b.family = family
	b.repositories.family = family
	if b.diagnostics != nil {
		b.diagnostics.family = family
	}
	return nil
}

// Prepare anonymous runtime-only I/O before launch. No package-state snapshot,
// installed-origin claim, named journal or filesystem output is created here.
func (b *apkRemovalFamilyLockBoundary) prepareLaunchIO(ctx context.Context) error {
	if b == nil || b.owner != b || b.closed || b.family != nil || b.diagnostics != nil || b.input != nil || b.repositories != nil || b.named == nil {
		return errors.New("APK original anonymous launch I/O is one-shot")
	}
	repositories, err := newAPKRemovalEmptyRepositories(ctx, b.supervisor)
	if err != nil {
		return err
	}
	b.repositories = repositories
	diagnostics, err := newAPKRemovalDiagnostics(ctx)
	if err != nil {
		return err
	}
	b.diagnostics = diagnostics
	input, err := newAPKRemovalPrelockConfirmationInput(ctx, b.supervisor, b.nativeImage, diagnostics.read)
	if err != nil {
		// The original boundary retains the partial diagnostics owner. Closure
		// uses a fresh context even if this preparation context has expired.
		return err
	}
	b.input = input
	return nil
}

func (b *apkRemovalFamilyLockBoundary) arm(ctx context.Context, record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int) error {
	if b == nil || b.owner != b || b.armed || b.closed || b.family == nil || len(tasks) != 1 || len(handles) != 1 || record.Root <= 1 || record.Tracer != unix.Gettid() {
		return errors.New("APK native lock boundary cannot arm outside its original first exec stop")
	}
	b.tracer = record.Tracer
	b.native = apkNativeProcess{PID: record.Root, ParentPID: b.supervisor.PID, Start: record.OriginalGroupStarts[record.Root], Executable: b.nativeImage}
	if err := b.checkStopped(ctx, record, tasks, handles); err != nil {
		return err
	}
	if err := b.checkNativeRepositories(ctx, handles[record.Root]); err != nil {
		return err
	}
	if b.startup != nil {
		if err := b.startup.Revalidate(ctx); err != nil {
			return err
		}
	}
	if err := b.revalidateArch(); err != nil {
		return err
	}
	if err := apkRemovalFamilyPtrace(unix.PTRACE_SETOPTIONS, record.Root, uintptr(record.Options|unix.PTRACE_O_TRACESYSGOOD)); err != nil {
		return err
	}
	// The native task remains at its original EXEC event. Any pending bootstrap
	// signal proof is retained here, before the first new-image instruction.
	b.execSignals = observeAPKRemovalNativeExecSignals(record.Root)
	b.retainBootstrapSignal()
	b.armed, b.execTail = true, true
	return nil
}

func (b *apkRemovalFamilyLockBoundary) checkStopped(ctx context.Context, record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int) error {
	if b == nil || b.owner != b || b.closed || ctx == nil || b.family == nil || record.Root != b.native.PID || record.Tracer != b.tracer || len(tasks) != 1 || len(handles) != 1 || record.OriginalGroupStarts[record.Root] != b.native.Start {
		return errors.New("APK native stopped boundary lost its original controller ledger")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	task := tasks[record.Root]
	if task == nil || !task.Stopped || !task.Announced || task.WaitingFor != 0 || task.Identity.Start != b.native.Start {
		return errors.New("APK native stopped boundary lacks its actual retained stop")
	}
	identity, err := readAPKRemovalFamilyTask(record.Root)
	if err != nil || identity.State != "t" || identity.TGID != record.Root || identity.Start != b.native.Start || identity.Parent != b.supervisor.PID || identity.Tracer != b.tracer || identity.NoNewPrivs != 1 || identity.Seccomp != 2 || identity.Filters != 1 {
		return errors.Join(errors.New("APK native stopped task identity or containment differs"), err)
	}
	entries, err := readAPKRemovalFamilyTasks(record.Root)
	if err != nil || !reflect.DeepEqual(entries, []int{record.Root}) {
		return errors.Join(errors.New("APK stopped-native thread inventory changed"), err)
	}
	fd, exists := handles[record.Root]
	if !exists {
		return errors.New("APK stopped-native original pidfd is absent")
	}
	entry, err := apkRemovalPollFD(fd, unix.POLLIN)
	if err != nil {
		return err
	}
	pid, _, err := apkRemovalFamilyPidfdTarget(fd)
	if err != nil || pid != record.Root {
		return errors.Join(errors.New("APK stopped-native original pidfd changed"), err)
	}
	poll := []unix.PollFd{entry}
	count, err := unix.Poll(poll, 0)
	if err != nil || count != 0 {
		return errors.Join(errors.New("APK stopped-native original process exited"), err)
	}
	file, err := os.Open(fmt.Sprintf("/proc/%d/exe", record.Root)) // #nosec G304 -- Exact original pidfd and controller-held ptrace stop exclude PID reuse.
	if err != nil {
		return err
	}
	if err := errors.Join(attestAPKRemovalChildExecutable(file, b.nativeImage), file.Close()); err != nil {
		return err
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return err
	}
	raw, readErr := readBoundedFirewallRemovalProcFile(proc, strconv.Itoa(record.Root)+"/cmdline", 8192)
	closeErr := proc.Close()
	want, argsErr := apkRemovalStoppedNativeArguments(b.selected)
	if readErr != nil || closeErr != nil || argsErr != nil || !bytes.Equal(raw, append([]byte(strings.Join(want, "\x00")), 0)) {
		return errors.Join(errors.New("APK stopped-native argv differs from the prospective profile"), readErr, closeErr, argsErr)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != b.boot {
		return errors.Join(errors.New("APK stopped-native original boot changed"), err)
	}
	return b.named.Revalidate(ctx)
}

func (b *apkRemovalFamilyLockBoundary) nativeDescriptor(number int) (apkTransitionIdentity, uint64, string, error) {
	var empty apkTransitionIdentity
	if number < 0 || number > 255 {
		return empty, 0, "", errors.New("APK native descriptor exceeds its bound")
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return empty, 0, "", err
	}
	raw, readErr := readBoundedFirewallRemovalProcFile(proc, fmt.Sprintf("%d/fdinfo/%d", b.native.PID, number), 4096)
	closeErr := proc.Close()
	if readErr != nil || closeErr != nil {
		return empty, 0, "", errors.Join(readErr, closeErr)
	}
	// O_PATH opens a separate metadata reference. It does not duplicate or
	// retain native's flock OFD; only the original keeper may do that.
	fd, err := unix.Open(fmt.Sprintf("/proc/%d/fd/%d", b.native.PID, number), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return empty, 0, "", err
	}
	file := os.NewFile(uintptr(fd), "apk-stopped-native-descriptor-metadata")
	info, statErr := file.Stat()
	mount, mountErr := openRCWireGuardMutexMount(file)
	closeErr = file.Close()
	if statErr != nil || mountErr != nil || closeErr != nil {
		return empty, 0, "", errors.Join(statErr, mountErr, closeErr)
	}
	return apkTransitionStat(info.Sys().(*syscall.Stat_t)), mount, string(raw), nil
}

func (b *apkRemovalFamilyLockBoundary) handle(ctx context.Context, record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int) error {
	if !b.armed || b.held || b.sequence >= 2048 {
		return errors.New("APK native syscall boundary is unavailable or exhausted")
	}
	if err := b.checkStopped(ctx, record, tasks, handles); err != nil {
		return err
	}
	info, err := readAPKRemovalNativeSyscall(record.Root)
	if err != nil {
		return err
	}
	b.sequence++
	if info.Operation == unix.PTRACE_SYSCALL_INFO_ENTRY {
		// The first new-image syscall permanently ends pre-entry signal eligibility.
		b.bootstrapSignal = nil
		if b.entry != nil {
			return errors.New("APK native syscall entry replaced an unpaired entry")
		}
		b.execTail = false
		if err := b.checkEntry(ctx, info); err != nil {
			return err
		}
		b.entry = &info
		return nil
	}
	if b.entry == nil {
		// Enabling syscall stops at the authenticated exec event can expose
		// that exec's own exit before the first new-image syscall entry.
		var regs unix.PtraceRegs
		if !b.execTail || info.Error || info.Result != 0 {
			return errors.New("APK native syscall exit has no original paired entry")
		}
		if err := unix.PtraceGetRegs(record.Root, &regs); err != nil || regs.Orig_rax != unix.SYS_EXECVE {
			return errors.Join(errors.New("APK native first syscall tail is not its original exec"), err)
		}
		b.execTail = false
		return nil
	}
	entry := *b.entry
	b.entry = nil
	if err := b.checkExit(ctx, entry, info); err != nil {
		return err
	}
	if b.held {
		return b.checkNativeRepositories(ctx, handles[record.Root])
	}
	return nil
}

func (b *apkRemovalFamilyLockBoundary) resolvePath(tid int, dirfd uint64, address uint64) (string, error) {
	name, err := readAPKRemovalStoppedString(tid, address)
	if err != nil || strings.ContainsAny(name, "\r\n") || filepath.Clean(name) != name {
		return "", errors.Join(errors.New("APK pre-lock path is not canonical"), err)
	}
	if filepath.IsAbs(name) {
		return name, nil
	}
	if b.rootFD < 0 || dirfd != uint64(b.rootFD) {
		return "", errors.New("APK pre-lock relative path lacks its original root descriptor")
	}
	if err := b.checkOpened(b.rootFD); err != nil {
		return "", err
	}
	return "/" + name, nil
}

func (b *apkRemovalFamilyLockBoundary) checkOpened(fd int) error {
	input, exists := b.opened[fd]
	if !exists {
		return errors.New("APK pre-lock descriptor has no original admitted open")
	}
	identity, mount, _, err := b.nativeDescriptor(fd)
	if err != nil || identity != input.identity || mount != input.mount {
		return errors.Join(errors.New("APK pre-lock descriptor changed its original object"), err)
	}
	return nil
}

func (b *apkRemovalFamilyLockBoundary) checkOutput(fd int) error {
	if fd != 1 && fd != 2 {
		return errors.New("APK pre-lock diagnostic descriptor differs")
	}
	identity, _, err := b.nativeOutputDescriptor(fd)
	if err != nil || identity.Size < 0 || identity.Size > 1<<20 {
		return errors.Join(errors.New("APK pre-lock diagnostic output exceeds its bound"), err)
	}
	// Writes may grow only this original retained output inode.
	identity.Size, identity.ModifiedSec, identity.ModifiedNS, identity.ChangedSec, identity.ChangedNS = b.output.Size, b.output.ModifiedSec, b.output.ModifiedNS, b.output.ChangedSec, b.output.ChangedNS
	if err != nil || identity != b.output {
		return errors.Join(errors.New("APK pre-lock diagnostic output lost its original inode"), err)
	}
	return nil
}

func (b *apkRemovalFamilyLockBoundary) CloseAfterReaping(ctx context.Context) error {
	if b == nil || b.owner != b || ctx == nil {
		return errors.New("APK native lock boundary closure lacks original ownership")
	}
	if b.closed {
		return nil
	}
	if b.family != nil {
		select {
		case <-b.family.done:
		default:
			return errors.New("APK native lock boundary retains its unreaped family")
		}
		if !b.family.final.Record.CleanupComplete {
			return errors.New("APK native lock boundary retains family cleanup debt")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.repositories != nil {
		if err := b.repositories.CloseAfterReaping(ctx); err != nil {
			return err
		}
	}
	b.closed = true
	var err error
	if b.input != nil {
		err = errors.Join(err, b.input.CloseAfterReaping(ctx))
	}
	if b.diagnostics != nil {
		err = errors.Join(err, b.diagnostics.CloseAfterReaping(ctx))
	}
	if b.arch != nil {
		err = errors.Join(err, b.arch.Close())
	}
	return errors.Join(err, b.named.Close())
}

func (b *apkRemovalFamilyLockBoundary) revalidateArch() error {
	if b.arch == nil {
		return nil
	}
	if b.startup == nil || b.startup.loader == nil || b.startup.loader.parents["/etc/apk"] == nil {
		return errors.New("APK architecture source lost its original retained parent")
	}
	want := b.readable["/etc/apk/arch"]
	info, err := b.arch.Stat()
	named, namedErr := b.startup.loader.parents["/etc/apk"].root.Lstat("arch")
	if err != nil || namedErr != nil || apkTransitionStat(info.Sys().(*syscall.Stat_t)) != want.Identity || apkTransitionStat(named.Sys().(*syscall.Stat_t)) != want.Identity {
		return errors.Join(errors.New("APK original architecture source changed"), err, namedErr)
	}
	raw, err := io.ReadAll(io.NewSectionReader(b.arch, 0, want.Identity.Size))
	if err != nil || apkTransitionDigest(raw) != want.SHA256 {
		return errors.Join(errors.New("APK original architecture bytes changed"), err)
	}
	return nil
}
