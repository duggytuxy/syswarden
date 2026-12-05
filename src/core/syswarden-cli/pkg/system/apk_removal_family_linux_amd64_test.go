//go:build linux && amd64

package system

import (
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Pure filter interpretation preserves the exercised fixed syscall boundary.
// These checks do not install a filter, create a tracer, or validate native APK.
func evaluateAPKRemovalFamilyBirthFilter(program []unix.SockFilter, arch, number uint32, flags uint64) (uint32, error) {
	return evaluateAPKRemovalFamilyFilter(program, arch, number, flags, 0)
}

func evaluateAPKRemovalFamilyFilter(program []unix.SockFilter, arch, number uint32, flags, operation uint64) (uint32, error) {
	var input [64]byte
	binary.LittleEndian.PutUint32(input[0:4], number)
	binary.LittleEndian.PutUint32(input[4:8], arch)
	binary.LittleEndian.PutUint64(input[16:24], flags)
	binary.LittleEndian.PutUint64(input[24:32], operation)
	var accumulator uint32
	for pc, steps := 0, 0; pc < len(program) && steps <= len(program); steps++ {
		instruction := program[pc]
		switch instruction.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			if instruction.K > uint32(len(input)-4) {
				return 0, errors.New("filter input offset out of bounds")
			}
			accumulator = binary.LittleEndian.Uint32(input[instruction.K : instruction.K+4])
			pc++
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, unix.BPF_JMP | unix.BPF_JGT | unix.BPF_K, unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			var yes bool
			switch instruction.Code & 0xf0 {
			case unix.BPF_JEQ:
				yes = accumulator == instruction.K
			case unix.BPF_JGE:
				yes = accumulator >= instruction.K
			case unix.BPF_JGT:
				yes = accumulator > instruction.K
			case unix.BPF_JSET:
				yes = accumulator&instruction.K != 0
			}
			pc++
			if yes {
				pc += int(instruction.Jt)
			} else {
				pc += int(instruction.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return instruction.K, nil
		default:
			return 0, errors.New("unexpected family filter instruction")
		}
	}
	return 0, errors.New("family filter has no bounded terminal verdict")
}

func TestAPKRemovalFamilyFilterBirthBoundary(t *testing.T) {
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	kill := uint32(unix.SECCOMP_RET_KILL_PROCESS)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	for _, item := range []struct {
		name         string
		arch, number uint32
		flags        uint64
		expected     uint32
	}{
		{"read", unix.AUDIT_ARCH_X86_64, unix.SYS_READ, 0, allow},
		{"fork", unix.AUDIT_ARCH_X86_64, unix.SYS_FORK, 0, allow},
		{"vfork", unix.AUDIT_ARCH_X86_64, unix.SYS_VFORK, 0, allow},
		{"clone", unix.AUDIT_ARCH_X86_64, unix.SYS_CLONE, uint64(syscall.SIGCHLD), allow},
		{"thread", unix.AUDIT_ARCH_X86_64, unix.SYS_CLONE, unix.CLONE_VM | unix.CLONE_THREAD | unix.CLONE_SIGHAND, allow},
		{"untraced", unix.AUDIT_ARCH_X86_64, unix.SYS_CLONE, unix.CLONE_UNTRACED | uint64(syscall.SIGCHLD), deny},
		{"untraced-high-bits", unix.AUDIT_ARCH_X86_64, unix.SYS_CLONE, 1<<40 | unix.CLONE_UNTRACED, deny},
		{"clone3", unix.AUDIT_ARCH_X86_64, unix.SYS_CLONE3, 0, unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{"ptrace", unix.AUDIT_ARCH_X86_64, unix.SYS_PTRACE, 0, deny},
		{"uring-setup", unix.AUDIT_ARCH_X86_64, unix.SYS_IO_URING_SETUP, 0, deny},
		{"uring-enter", unix.AUDIT_ARCH_X86_64, unix.SYS_IO_URING_ENTER, 0, deny},
		{"uring-register", unix.AUDIT_ARCH_X86_64, unix.SYS_IO_URING_REGISTER, 0, deny},
		{"foreign-abi", unix.AUDIT_ARCH_I386, unix.SYS_READ, 0, kill},
		{"x32", unix.AUDIT_ARCH_X86_64, 0x40000000 | unix.SYS_CLONE, 0, kill},
		{"legacy-low", unix.AUDIT_ARCH_X86_64, 512, 0, kill},
		{"legacy-high", unix.AUDIT_ARCH_X86_64, 547, 0, kill},
		{"outside-legacy-low", unix.AUDIT_ARCH_X86_64, 511, 0, allow},
		{"outside-legacy-high", unix.AUDIT_ARCH_X86_64, 548, 0, allow},
		{"negative-number", unix.AUDIT_ARCH_X86_64, ^uint32(0), 0, kill},
	} {
		t.Run(item.name, func(t *testing.T) {
			result, err := evaluateAPKRemovalFamilyBirthFilter(apkRemovalFamilyFilterProgram(), item.arch, item.number, item.flags)
			if err != nil || result != item.expected {
				t.Fatal("unexpected filter verdict", result, err)
			}
		})
	}
}

func TestAPKRemovalFamilyFilterNativeLockBoundary(t *testing.T) {
	for _, item := range []struct {
		name      string
		operation uint64
		verdict   uint32
	}{
		{"exclusive", 2, unix.SECCOMP_RET_ALLOW}, {"exclusive-nonblocking", 6, unix.SECCOMP_RET_ALLOW},
		{"unlock", 8, unix.SECCOMP_RET_ERRNO | 1}, {"unlock-nonblocking", 12, unix.SECCOMP_RET_ERRNO | 1},
		{"shared", 1, unix.SECCOMP_RET_ERRNO | 1}, {"shared-nonblocking", 5, unix.SECCOMP_RET_ERRNO | 1},
		{"zero", 0, unix.SECCOMP_RET_ERRNO | 1}, {"mixed", 3, unix.SECCOMP_RET_ERRNO | 1},
		{"negative", ^uint64(0), unix.SECCOMP_RET_ERRNO | 1},
		{"high-exclusive", 1<<40 | 2, unix.SECCOMP_RET_ALLOW},
		{"high-unlock", 1<<40 | 8, unix.SECCOMP_RET_ERRNO | 1},
	} {
		t.Run(item.name, func(t *testing.T) {
			verdict, err := evaluateAPKRemovalFamilyFilter(apkRemovalFamilyFilterProgram(), unix.AUDIT_ARCH_X86_64, unix.SYS_FLOCK, 37, item.operation)
			if err != nil || verdict != item.verdict {
				t.Fatal("exclusive flock filter verdict differs", verdict, err)
			}
		})
	}
}

func TestAPKRemovalFamilyControllerCancellationAndBoundedCleanup(t *testing.T) {
	calls := 0
	c := &apkRemovalFamilyController{cancel: func() { calls++ }, done: make(chan struct{})}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if joined, err := c.Join(cancelled, apkNativeProcess{}, apkNativeProcess{}); joined != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled join retained authority", joined, err)
	}
	if result := c.Close(nil); result.Err == nil || result.Record.CleanupComplete { //nolint:staticcheck // SA1012: Missing cleanup authority must leave the original family open.
		t.Fatal("unbounded cleanup reported closure", result)
	}
	expired, expire := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer expire()
	if result := c.Close(expired); !errors.Is(result.Err, context.DeadlineExceeded) || result.Record.CleanupComplete {
		t.Fatal("expired cleanup reported closure", result)
	}
	cleanup, finish := context.WithTimeout(t.Context(), time.Second)
	defer finish()
	c.final = apkRemovalFamilyFinished{Record: apkRemovalFamilyRecord{CleanupComplete: true}, Err: context.Canceled}
	close(c.done)
	result := c.Close(cleanup)
	if !result.Record.CleanupComplete || !errors.Is(result.Err, context.Canceled) || calls != 1 {
		t.Fatal("resource closure concealed operation failure or repeated cancellation", result, calls)
	}
}

func TestAPKRemovalFamilyAcceptedJoinCancellationClosesCopies(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	handle := os.NewFile(uintptr(fd), "inert-joined-original-handle")
	defer handle.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &apkRemovalFamilyController{done: make(chan struct{}), requests: make(chan apkRemovalFamilyJoinRequest)}
	delivered := make(chan struct{})
	go func() {
		request := <-c.requests
		cancel()
		request.Reply <- apkRemovalFamilyJoinReply{Custody: &apkRemovalFamilyJoined{Groups: []apkRemovalFamilyGroup{{Handle: handle}}}}
		close(delivered)
	}()
	joined, err := c.Join(ctx, apkNativeProcess{}, apkNativeProcess{})
	<-delivered
	if joined != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled accepted join retained custody", joined, err)
	}
	if _, err := handle.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("canceled accepted join leaked a process handle", err)
	}
}

func TestAPKRemovalFamilyUsesBoundedKernelProcessObservation(t *testing.T) {
	value, err := readAPKRemovalFamilyTask(os.Getpid())
	if err != nil || value.TID != os.Getpid() || value.TGID != os.Getpid() || value.Start == 0 {
		t.Fatal("original kernel process observation failed", value, err)
	}
	tasks, err := readAPKRemovalFamilyTasks(os.Getpid())
	if err != nil || len(tasks) == 0 {
		t.Fatal("kernel thread observation failed", tasks, err)
	}
	if _, err := readAPKRemovalFamilyProc(1, "status", 4096); err == nil {
		t.Fatal("unbound task admitted")
	}
	if _, err := readAPKRemovalFamilyProc(os.Getpid(), "../status", 4096); err == nil {
		t.Fatal("unbounded process input admitted")
	}
}

func TestAPKRemovalFamilyRejectsUnboundRoleJoin(t *testing.T) {
	if joined, err := joinAPKRemovalFamily(t.Context(), apkRemovalFamilyRecord{}, nil, nil, apkNativeProcess{}, apkNativeProcess{}); joined != nil || err == nil {
		t.Fatal("absent original roles acquired family custody", joined, err)
	}
	if controller, err := startAPKRemovalFamily(nil, nil, nil); controller != nil || err == nil { //nolint:staticcheck // SA1012: The missing caller context must be refused.
		t.Fatal("incomplete launcher acquired authority", controller, err)
	}
}

func apkFixturePollFile(t *testing.T, file *os.File) unix.PollFd {
	t.Helper()
	descriptor := file.Fd()
	if descriptor <= 1<<31-1 {
		return unix.PollFd{Fd: int32(descriptor), Events: unix.POLLIN}
	}
	t.Fatal("fixture descriptor exceeds the native poll range")
	return unix.PollFd{}
}

func TestAPKRemovalFamilyWaitsForDelayedKeeperReap(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	// A fresh test process exits without executing any test, APK, filter or tracer.
	command := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^$", "-test.timeout=2s")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	fd, err := unix.PidfdOpen(command.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	entry, err := apkRemovalPollFD(fd, unix.POLLIN)
	if err != nil {
		t.Fatal(err)
	}
	original := []unix.PollFd{entry}
	if n, err := unix.Poll(original, 2000); err != nil || n != 1 || original[0].Revents&unix.POLLIN == 0 || original[0].Revents&unix.POLLHUP != 0 {
		t.Fatalf("original fixture must exit while still unreaped: %d %v %+v", n, err, original)
	}
	polls, pauses := 0, 0
	poll := func(fds []unix.PollFd, timeout int) (int, error) {
		polls++
		if timeout != 0 {
			t.Fatal("reaping observation became blocking")
		}
		n, err := unix.Poll(fds, timeout)
		if polls == 1 && (err != nil || len(fds) != 1 || fds[0].Revents&unix.POLLHUP != 0) {
			t.Fatal("first observation did not preserve exited-only state", err)
		}
		return n, err
	}
	pause := func(delay time.Duration) {
		pauses++
		if pauses != 1 || polls != 1 || delay <= 0 || delay > time.Millisecond {
			t.Fatalf("keeper reaping must follow one incomplete observation: polls=%d pauses=%d delay=%s", polls, pauses, delay)
		}
		if err := command.Wait(); err != nil {
			t.Fatal(err)
		}
		waited = true
	}
	if err := waitAPKRemovalFamilyReapedWith(map[int]int{command.Process.Pid: fd}, time.Now().Add(time.Second), poll, time.Now, pause); err != nil {
		t.Fatal(err)
	}
	if polls != 2 || pauses != 1 || !waited {
		t.Fatalf("original keeper wait was not required: polls=%d pauses=%d waited=%v", polls, pauses, waited)
	}
	if n, err := unix.Poll(original, 0); err != nil || n != 1 || original[0].Revents&(unix.POLLIN|unix.POLLHUP) != unix.POLLIN|unix.POLLHUP {
		t.Fatal("original pidfd lacks final reaping proof", err)
	}
}

func TestAPKRemovalFamilyUnreapedDeadlinePreservesFailure(t *testing.T) {
	start := time.Unix(100, 0)
	current := start
	deadline := start.Add(2500 * time.Microsecond)
	polls, pauses := 0, 0
	poll := func(fds []unix.PollFd, timeout int) (int, error) {
		polls++
		if timeout != 0 || len(fds) != 2 {
			t.Fatal("original family reaping inventory changed")
		}
		for index := range fds {
			fds[index].Revents = unix.POLLIN
			if fds[index].Fd == 11 {
				fds[index].Revents |= unix.POLLHUP
			}
		}
		return len(fds), nil
	}
	pause := func(delay time.Duration) {
		pauses++
		if delay <= 0 || delay > time.Millisecond || current.Add(delay).After(deadline) {
			t.Fatal("original cleanup deadline was extended")
		}
		current = current.Add(delay)
	}
	err := waitAPKRemovalFamilyReapedWith(map[int]int{101: 11, 102: 12}, deadline, poll, func() time.Time { return current }, pause)
	if err == nil || !strings.Contains(err.Error(), "remain unreaped at cleanup deadline") || current != deadline || polls != 4 || pauses != 3 {
		t.Fatalf("unreaped original family debt was lost: err=%v now=%v polls=%d pauses=%d", err, current, polls, pauses)
	}
}
