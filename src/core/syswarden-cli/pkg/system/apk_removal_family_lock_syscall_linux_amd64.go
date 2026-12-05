//go:build linux && amd64

package system

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

type apkRemovalNativeSyscall struct {
	Operation uint8
	Number    uint64
	Arguments [6]uint64
	Result    int64
	Error     bool
}

// The fixed AMD64 kernel layout is decoded from bytes, including the actual
// returned length. Entry/exit is never inferred by toggling across signals.
func decodeAPKRemovalNativeSyscall(raw []byte, count uintptr) (apkRemovalNativeSyscall, error) {
	var value apkRemovalNativeSyscall
	if len(raw) != 88 || count > uintptr(len(raw)) || count < 24 || raw[1] != 0 || raw[2] != 0 || raw[3] != 0 || binary.LittleEndian.Uint32(raw[4:8]) != unix.AUDIT_ARCH_X86_64 {
		return value, errors.New("APK native syscall stop has an unsupported kernel layout or architecture")
	}
	value.Operation = raw[0]
	switch value.Operation {
	case unix.PTRACE_SYSCALL_INFO_ENTRY:
		if count != 80 {
			return value, errors.New("APK native syscall entry is truncated or extended")
		}
		value.Number = binary.LittleEndian.Uint64(raw[24:32])
		for i := range value.Arguments {
			value.Arguments[i] = binary.LittleEndian.Uint64(raw[32+i*8 : 40+i*8])
		}
	case unix.PTRACE_SYSCALL_INFO_EXIT:
		if count != 33 || raw[32] > 1 {
			return value, errors.New("APK native syscall exit is truncated, extended or ambiguous")
		}
		if _, err := binary.Decode(raw[24:32], binary.LittleEndian, &value.Result); err != nil {
			return value, err
		}
		value.Error = raw[32] != 0
	default:
		return value, errors.New("APK native stop is not an original syscall entry or exit")
	}
	return value, nil
}

func readAPKRemovalNativeSyscall(tid int) (apkRemovalNativeSyscall, error) {
	var raw [88]byte
	count, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GET_SYSCALL_INFO, uintptr(tid), uintptr(len(raw)), uintptr(unsafe.Pointer(&raw[0])), 0, 0) // #nosec G103 -- Immediate bounded kernel write to the fixed Linux AMD64 syscall-info layout.
	runtime.KeepAlive(raw)
	if errno != 0 {
		return apkRemovalNativeSyscall{}, errno
	}
	return decodeAPKRemovalNativeSyscall(raw[:], count)
}

func readAPKRemovalStoppedString(tid int, address uint64) (string, error) {
	if tid <= 1 || address == 0 || address >= 1<<47 {
		return "", errors.New("APK native syscall path address is invalid")
	}
	var out []byte
	for len(out) <= 4096 {
		aligned := uintptr(address) &^ uintptr(7)
		var word [8]byte
		n, err := unix.PtracePeekData(tid, aligned, word[:])
		if err != nil || n != len(word) {
			return "", errors.Join(errors.New("APK native stopped path is unreadable"), err)
		}
		for _, value := range word[uintptr(address)-aligned:] {
			if value == 0 {
				if len(out) == 0 || len(out) > 4096 {
					return "", errors.New("APK native stopped path is empty or oversized")
				}
				return string(out), nil
			}
			out = append(out, value)
			address++
		}
	}
	return "", errors.New("APK native stopped path exceeds its fixed bound")
}

func apkRemovalNativeScalarSyscall(entry apkRemovalNativeSyscall) error {
	a := entry.Arguments
	switch entry.Number {
	case unix.SYS_BRK, unix.SYS_MUNMAP, unix.SYS_MADVISE,
		unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_SIGALTSTACK,
		unix.SYS_SET_TID_ADDRESS, unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ,
		unix.SYS_GETPID, unix.SYS_GETPPID, unix.SYS_GETTID,
		unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID,
		unix.SYS_UNAME, unix.SYS_CLOCK_GETTIME, unix.SYS_CLOCK_GETRES,
		unix.SYS_GETTIMEOFDAY, unix.SYS_SYSINFO, unix.SYS_GETRANDOM:
		return nil
	case unix.SYS_ARCH_PRCTL:
		if a[0] == 0x1002 { // Linux AMD64 ARCH_SET_FS.
			return nil
		}
	case unix.SYS_UMASK:
		// Pinned APK initializes its process-local mask before opening the DB.
		// Namespace writes remain subject to their independent entry guards.
		if a[0] == 0 {
			return nil
		}
	case unix.SYS_PRLIMIT64:
		if a[0] == 0 && a[2] == 0 {
			return nil
		}
	case unix.SYS_MPROTECT:
		if a[2]&^(uint64(unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC)) == 0 && a[2]&(unix.PROT_WRITE|unix.PROT_EXEC) != unix.PROT_WRITE|unix.PROT_EXEC {
			return nil
		}
	}
	return fmt.Errorf("APK pre-lock syscall %d is outside the reviewed scalar profile", entry.Number)
}
