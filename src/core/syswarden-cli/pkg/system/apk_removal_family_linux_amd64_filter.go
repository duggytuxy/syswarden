//go:build linux && amd64

package system

import (
	"fmt"
	"golang.org/x/sys/unix"
	"runtime"
	"syscall"
	"unsafe"
)

// This fixed AMD64 filter is inherited across every supported fork and exec.
// It denies untraced clone, clone3, ptrace, io_uring and native-flock release or
// downgrade. It is not a general syscall sandbox or product-removal authority.
func apkRemovalFamilyFilterProgram() []unix.SockFilter {
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	jump := func(op uint16, value uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | op | unix.BPF_K, K: value, Jt: yes, Jf: no}
	}
	ret := func(value uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: value} }
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	return []unix.SockFilter{
		load(4),
		jump(unix.BPF_JEQ, unix.AUDIT_ARCH_X86_64, 1, 0),
		ret(unix.SECCOMP_RET_KILL_PROCESS),
		load(0),
		jump(unix.BPF_JSET, 0x40000000, 0, 1),
		ret(unix.SECCOMP_RET_KILL_PROCESS),
		jump(unix.BPF_JGE, 512, 0, 2),
		jump(unix.BPF_JGT, 547, 1, 0),
		ret(unix.SECCOMP_RET_KILL_PROCESS),
		jump(unix.BPF_JEQ, unix.SYS_CLONE3, 0, 1),
		ret(unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)),
		jump(unix.BPF_JEQ, unix.SYS_PTRACE, 0, 1),
		ret(deny),
		jump(unix.BPF_JEQ, unix.SYS_IO_URING_SETUP, 0, 1),
		ret(deny),
		jump(unix.BPF_JEQ, unix.SYS_IO_URING_ENTER, 0, 1),
		ret(deny),
		jump(unix.BPF_JEQ, unix.SYS_IO_URING_REGISTER, 0, 1),
		ret(deny),
		// Keep a retained exclusive flock from being unlocked or downgraded
		// through another descriptor sharing its open-file description.
		jump(unix.BPF_JEQ, unix.SYS_FLOCK, 0, 5),
		load(24),
		jump(unix.BPF_JEQ, unix.LOCK_EX, 2, 0),
		jump(unix.BPF_JEQ, unix.LOCK_EX|unix.LOCK_NB, 1, 0),
		ret(deny),
		ret(unix.SECCOMP_RET_ALLOW),
		jump(unix.BPF_JEQ, unix.SYS_CLONE, 0, 3),
		load(16),
		jump(unix.BPF_JSET, unix.CLONE_UNTRACED, 0, 1),
		ret(deny),
		ret(unix.SECCOMP_RET_ALLOW),
	}
}

// The caller is a disposable child. Any failure requires immediate exit;
// there is no fallback to a partially synchronized or absent filter.
type apkRemovalFamilyFilterSyncError struct {
	result uintptr
	errno  syscall.Errno
}

func (e *apkRemovalFamilyFilterSyncError) Error() string {
	return fmt.Sprintf("APK family filter synchronization failed: result=%d errno=%v", e.result, e.errno)
}

func installAPKRemovalFamilyFilter() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	program := apkRemovalFamilyFilterProgram()
	length := len(program)
	if length == 0 || length > unix.BPF_MAXINSNS {
		return fmt.Errorf("invalid APK family filter length %d", length)
	}
	filter := unix.SockFprog{Len: uint16(length), Filter: &program[0]}
	result, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&filter))) // #nosec G103 -- TSYNC copies this fixed SockFprog and its bounded instruction slice during this syscall. Both stay live below.
	runtime.KeepAlive(program)
	runtime.KeepAlive(filter)
	if errno != 0 || result != 0 {
		return &apkRemovalFamilyFilterSyncError{result, errno}
	}
	return nil
}
