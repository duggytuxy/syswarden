//go:build linux && amd64

package system

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// These observations are private refusal data. Read failures never relax the
// original deny decision, and no field supplies signal or resume authority.
type apkRemovalNativeExecSignals struct {
	TID           int                           `json:"tid"`
	Available     bool                          `json:"available"`
	Errno         uint64                        `json:"errno"`
	Error         string                        `json:"error"`
	StatusSHA256  string                        `json:"status_sha256"`
	Pending       uint64                        `json:"pending"`
	SharedPending uint64                        `json:"shared_pending"`
	Blocked       uint64                        `json:"blocked"`
	Ignored       uint64                        `json:"ignored"`
	Caught        uint64                        `json:"caught"`
	Registers     apkRemovalNativeWaitRegisters `json:"registers"`
}

type apkRemovalNativeWaitSignalInfo struct {
	Available     bool   `json:"available"`
	Errno         uint64 `json:"errno"`
	Signal        int32  `json:"signal"`
	SignalErrno   int32  `json:"signal_errno"`
	Code          int32  `json:"code"`
	SenderDefined bool   `json:"sender_defined"`
	SenderPID     int32  `json:"sender_pid"`
	SenderUID     uint32 `json:"sender_uid"`
}

type apkRemovalNativeWaitRegisters struct {
	Available   bool   `json:"available"`
	Errno       uint64 `json:"errno"`
	Error       string `json:"error"`
	RIP         uint64 `json:"rip"`
	RSP         uint64 `json:"rsp"`
	OriginalRAX uint64 `json:"original_rax"`
	RAX         uint64 `json:"rax"`
	Flags       uint64 `json:"flags"`
	CodeSegment uint64 `json:"code_segment"`
}

func apkRemovalDiagnosticErrno(err error) uint64 {
	var errno unix.Errno
	if errors.As(err, &errno) {
		return uint64(errno)
	}
	return 0
}

func observeAPKRemovalNativeExecSignals(tid int) (result apkRemovalNativeExecSignals) {
	result.TID = tid
	result.Registers = observeAPKRemovalNativeWaitRegisters(tid)
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		result.Errno = apkRemovalDiagnosticErrno(err)
		result.Error = err.Error()
		return result
	}
	raw, readErr := readBoundedFirewallRemovalProcFile(proc, fmt.Sprintf("%d/status", tid), 64<<10)
	if err := errors.Join(readErr, proc.Close()); err != nil {
		result.Errno = apkRemovalDiagnosticErrno(err)
		result.Error = err.Error()
		return result
	}
	result.StatusSHA256 = apkTransitionDigest(raw)
	parsed, err := parseAPKRemovalNativeExecSignals(raw)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	parsed.TID, parsed.StatusSHA256 = tid, result.StatusSHA256
	parsed.Registers = result.Registers
	return parsed
}

func parseAPKRemovalNativeExecSignals(raw []byte) (result apkRemovalNativeExecSignals, err error) {
	if len(raw) == 0 || len(raw) > 64<<10 || raw[len(raw)-1] != '\n' || strings.ContainsAny(string(raw), "\x00\r") {
		return result, errors.New("APK private exec signal status is malformed")
	}
	fields := map[string]*uint64{"SigPnd": &result.Pending, "ShdPnd": &result.SharedPending, "SigBlk": &result.Blocked, "SigIgn": &result.Ignored, "SigCgt": &result.Caught}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		name, value, ok := strings.Cut(line, ":")
		target, wanted := fields[name]
		if !ok || !wanted {
			continue
		}
		value = strings.TrimSpace(value)
		if seen[name] || len(value) != 16 {
			return result, errors.New("APK private exec signal status repeats or truncates a mask")
		}
		mask, e := strconv.ParseUint(value, 16, 64)
		if e != nil || fmt.Sprintf("%016x", mask) != value {
			return result, errors.New("APK private exec signal status has a noncanonical mask")
		}
		*target = mask
		seen[name] = true
	}
	if len(seen) != len(fields) {
		return result, errors.New("APK private exec signal status lacks a mask")
	}
	result.Available = true
	return result, nil
}

func decodeAPKRemovalNativeWaitSignalInfo(raw [128]byte, errno unix.Errno) (result apkRemovalNativeWaitSignalInfo) {
	result.Errno = uint64(errno)
	if errno != 0 {
		return result
	}
	// Linux AMD64 siginfo_t has three int32 header fields and an eight-byte
	// aligned union at byte 16. Only user/queue/tgkill codes define these sender
	// fields here; positive kernel-specific union layouts remain uninterpreted.
	var header [3]int32
	if _, err := binary.Decode(raw[:12], binary.LittleEndian, &header); err != nil {
		return result
	}
	result.Signal, result.SignalErrno, result.Code = header[0], header[1], header[2]
	if result.Code == 0 || result.Code == -1 || result.Code == -6 {
		if _, err := binary.Decode(raw[16:20], binary.LittleEndian, &result.SenderPID); err != nil {
			return result
		}
		result.SenderDefined = true
		result.SenderUID = binary.LittleEndian.Uint32(raw[20:24])
	}
	result.Available = true
	return result
}

// Called only by the original tracer while the actual unexpected wait remains
// stopped. Both ptrace requests are observations. No stop is resumed here.
func captureAPKRemovalNativeWaitRefusal(tid int, status unix.WaitStatus, sequence uint64, execSignals apkRemovalNativeExecSignals, execTail, entryPending bool) error {
	e := newAPKRemovalNativeWaitRefusal(tid, status, sequence).(*apkRemovalNativeWaitRefusal)
	e.observation.ExecSignals = execSignals
	e.observation.ExecTailPending = execTail
	e.observation.SyscallEntryPending = entryPending
	var raw [128]byte
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GETSIGINFO, uintptr(tid), 0, uintptr(unsafe.Pointer(&raw[0])), 0, 0) // #nosec G103 -- Synchronous kernel write to the fixed AMD64 siginfo buffer.
	runtime.KeepAlive(raw)
	e.observation.SignalInfo = decodeAPKRemovalNativeWaitSignalInfo(raw, errno)
	e.observation.Registers = observeAPKRemovalNativeWaitRegisters(tid)
	return e
}

// The caller holds the actual original EXEC or unexpected wait stop throughout.
func observeAPKRemovalNativeWaitRegisters(tid int) apkRemovalNativeWaitRegisters {
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(tid, &regs); err != nil {
		return apkRemovalNativeWaitRegisters{Errno: apkRemovalDiagnosticErrno(err), Error: err.Error()}
	}
	return apkRemovalNativeWaitRegisters{Available: true, RIP: regs.Rip, RSP: regs.Rsp, OriginalRAX: regs.Orig_rax, RAX: regs.Rax, Flags: regs.Eflags, CodeSegment: regs.Cs}
}
