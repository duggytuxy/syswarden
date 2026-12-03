//go:build linux && amd64

package system

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// Only the original tracer records this proof at the authenticated first EXEC
// stop. The pending signal belongs to the disposable Go bootstrap. It must be
// disposed before any new-image instruction, never as a general SIGURG policy.
type apkRemovalBootstrapSignal struct {
	owner       *apkRemovalFamilyLockBoundary
	tid         int
	uid         uint32
	registers   unix.PtraceRegs
	execSignals apkRemovalNativeExecSignals
	consumed    bool
}

const apkRemovalBootstrapSignalMask = uint64(1) << (uint(unix.SIGURG) - 1)

func (b *apkRemovalFamilyLockBoundary) retainBootstrapSignal() {
	observed := b.execSignals
	if !observed.Available || observed.Errno != 0 || observed.Error != "" || observed.TID != b.native.PID || observed.Pending != apkRemovalBootstrapSignalMask || observed.SharedPending != 0 || observed.Blocked != 0 || observed.Ignored != 0 || observed.Caught != 0 {
		return
	}
	var registers unix.PtraceRegs
	if unix.PtraceGetRegs(b.native.PID, &registers) != nil || registers.Orig_rax != unix.SYS_EXECVE || registers.Rax != ^uint64(37) || registers.Rip == 0 || registers.Rsp == 0 || registers.Eflags != 0x202 || registers.Cs != 0x33 || !apkRemovalBootstrapRegistersMatch(observed.Registers, registers) {
		return
	}
	uid := os.Getuid()
	if uid < 0 || uid > 1<<32-1 {
		return
	}
	b.bootstrapSignal = &apkRemovalBootstrapSignal{owner: b, tid: b.native.PID, uid: uint32(uid), registers: registers, execSignals: observed}
}

func apkRemovalBootstrapRegistersMatch(observed apkRemovalNativeWaitRegisters, registers unix.PtraceRegs) bool {
	return observed.Available && observed.Errno == 0 && observed.Error == "" && observed.RIP == registers.Rip && observed.RSP == registers.Rsp && observed.OriginalRAX == registers.Orig_rax && observed.RAX == registers.Rax && observed.Flags == registers.Eflags && observed.CodeSegment == registers.Cs
}

// This predicate is data-only. The caller must still establish the original
// live stop, pidfd, tracer, image, task inventory and unchanged named lock.
func (b *apkRemovalFamilyLockBoundary) matchesBootstrapSignal(observed apkRemovalNativeWaitRefusalObservation, current apkRemovalNativeExecSignals, registers unix.PtraceRegs) bool {
	p := b.bootstrapSignal
	if b.owner != b || p == nil || p.owner != b || p.consumed || p.tid != b.native.PID || !b.armed || b.closed || b.held || b.claimed || b.sequence != 1 || b.execTail || b.entry != nil || b.rootFD != -1 || b.lockFD != -1 || b.lockMount != 0 || len(b.opened) != 0 || b.entryPath != "" || b.entryKind != "" {
		return false
	}
	if observed.TID != p.tid || observed.Status != uint32(unix.SIGURG)<<8|0x7f || observed.Signal != int(unix.SIGURG) || observed.Event != 0 || observed.Sequence != 1 || observed.ExecTailPending || observed.SyscallEntryPending || observed.ExecSignals != p.execSignals || b.execSignals != p.execSignals {
		return false
	}
	original := p.execSignals
	if !original.Available || original.Errno != 0 || original.Error != "" || original.TID != p.tid || original.Pending != apkRemovalBootstrapSignalMask || original.SharedPending != 0 || original.Blocked != 0 || original.Ignored != 0 || original.Caught != 0 || p.registers.Orig_rax != unix.SYS_EXECVE || p.registers.Rax != ^uint64(37) || p.registers.Rip == 0 || p.registers.Rsp == 0 || p.registers.Eflags != 0x202 || p.registers.Cs != 0x33 || !apkRemovalBootstrapRegistersMatch(original.Registers, p.registers) {
		return false
	}
	signal := observed.SignalInfo
	if !signal.Available || signal.Errno != 0 || signal.Signal != int32(unix.SIGURG) || signal.SignalErrno != 0 || signal.Code != -6 || !signal.SenderDefined || int64(signal.SenderPID) != int64(p.tid) || signal.SenderUID != p.uid {
		return false
	}
	if !current.Available || current.Errno != 0 || current.Error != "" || current.TID != p.tid || current.Pending != 0 || current.SharedPending != 0 || current.Blocked != 0 || current.Ignored != 0 || current.Caught != 0 {
		return false
	}
	// EXEC's successful syscall tail changes only RAX. Compare every retained
	// AMD64 register, including values not printed in the private diagnostics.
	want := p.registers
	want.Rax = 0
	return registers == want && apkRemovalBootstrapRegistersMatch(observed.Registers, registers) && apkRemovalBootstrapRegistersMatch(current.Registers, registers)
}

func (b *apkRemovalFamilyLockBoundary) consumeBootstrapSignal(ctx context.Context, record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int, refusal error) (bool, error) {
	refused, ok := refusal.(*apkRemovalNativeWaitRefusal)
	if !ok || b == nil || b.bootstrapSignal == nil || b.bootstrapSignal.consumed {
		return false, nil
	}
	if err := b.checkStopped(ctx, record, tasks, handles); err != nil {
		return false, err
	}
	current := observeAPKRemovalNativeExecSignals(record.Root)
	var registers unix.PtraceRegs
	if unix.PtraceGetRegs(record.Root, &registers) != nil || !b.matchesBootstrapSignal(refused.observationCopy(), current, registers) {
		return false, nil
	}
	// Consume before the sole caller can issue PTRACE_SYSCALL(signal=0). A failed
	// resume leaves this proof spent and the actual controller performs cleanup.
	b.bootstrapSignal.consumed = true
	return true, nil
}
