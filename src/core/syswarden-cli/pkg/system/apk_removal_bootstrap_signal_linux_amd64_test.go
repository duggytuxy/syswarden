//go:build linux && amd64

package system

import (
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// This fixture tests only the data predicate. It cannot supply the controller
// ledger, original pidfd or actual ptrace stop required by consumeBootstrapSignal.
func apkBootstrapSignalPredicateFixture() (*apkRemovalFamilyLockBoundary, apkRemovalNativeWaitRefusalObservation, apkRemovalNativeExecSignals, unix.PtraceRegs) {
	regs := unix.PtraceRegs{Rip: 0x400078, Rsp: 0x7fff00001000, Orig_rax: unix.SYS_EXECVE, Rax: ^uint64(37), Eflags: 0x202, Cs: 0x33, Ss: 0x2b}
	summary := func(r unix.PtraceRegs) apkRemovalNativeWaitRegisters {
		return apkRemovalNativeWaitRegisters{Available: true, RIP: r.Rip, RSP: r.Rsp, OriginalRAX: r.Orig_rax, RAX: r.Rax, Flags: r.Eflags, CodeSegment: r.Cs}
	}
	b := &apkRemovalFamilyLockBoundary{native: apkNativeProcess{PID: 123}, armed: true, sequence: 1, rootFD: -1, lockFD: -1}
	b.owner = b
	b.execSignals = apkRemovalNativeExecSignals{TID: 123, Available: true, Pending: apkRemovalBootstrapSignalMask, Registers: summary(regs)}
	b.bootstrapSignal = &apkRemovalBootstrapSignal{owner: b, tid: 123, uid: 1000, registers: regs, execSignals: b.execSignals}
	regs.Rax = 0
	observed := apkRemovalNativeWaitRefusalObservation{TID: 123, Status: uint32(unix.SIGURG)<<8 | 0x7f, Signal: int(unix.SIGURG), Sequence: 1, ExecSignals: b.execSignals, Registers: summary(regs), SignalInfo: apkRemovalNativeWaitSignalInfo{Available: true, Signal: int32(unix.SIGURG), Code: -6, SenderDefined: true, SenderPID: 123, SenderUID: 1000}}
	current := apkRemovalNativeExecSignals{TID: 123, Available: true, Registers: summary(regs)}
	return b, observed, current, regs
}

func TestAPKRemovalBootstrapSignalRequiresExactOriginalProof(t *testing.T) {
	type mutate func(*apkRemovalFamilyLockBoundary, *apkRemovalNativeWaitRefusalObservation, *apkRemovalNativeExecSignals, *unix.PtraceRegs)
	cases := map[string]mutate{
		"copied-boundary": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.owner = &apkRemovalFamilyLockBoundary{}
		},
		"foreign-proof": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.bootstrapSignal.owner = &apkRemovalFamilyLockBoundary{}
		},
		"missing-proof": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.bootstrapSignal = nil
		},
		"consumed": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.bootstrapSignal.consumed = true
		},
		"proof-task": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.bootstrapSignal.tid++
		},
		"unarmed": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.armed = false
		},
		"closed": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.closed = true
		},
		"held": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.held = true
		},
		"claimed": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.claimed = true
		},
		"early": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.sequence = 0
		},
		"late": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.sequence = 2
		},
		"exec-tail": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.execTail = true
		},
		"syscall-entry": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.entry = &apkRemovalNativeSyscall{}
		},
		"root-open": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.rootFD = 5
		},
		"lock-open": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.lockFD = 6
		},
		"lock-mount": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.lockMount = 1
		},
		"opened-input": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.opened = map[int]apkRemovalNativeOpenedInput{8: {}}
		},
		"entry-path": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.entryPath = "/fixture"
		},
		"entry-kind": func(b *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			b.entryKind = "input"
		},
		"foreign-task": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.TID++
		},
		"wrong-status": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.Status++
		},
		"wrong-signal": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.Signal = int(unix.SIGTERM)
		},
		"birth-event": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.Event = unix.PTRACE_EVENT_CLONE
		},
		"wrong-sequence": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.Sequence++
		},
		"observed-tail": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.ExecTailPending = true
		},
		"observed-entry": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SyscallEntryPending = true
		},
		"changed-exec-proof": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.ExecSignals.Pending = 0
		},
		"missing-siginfo": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.Available = false
		},
		"siginfo-error": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.Errno = 1
		},
		"siginfo-signal": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.Signal = int32(unix.SIGTERM)
		},
		"signal-errno": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.SignalErrno = 1
		},
		"si-user": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.Code = 0
		},
		"si-queue": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.Code = -1
		},
		"sender-undefined": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.SenderDefined = false
		},
		"foreign-sender": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.SenderPID++
		},
		"wrong-uid": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.SignalInfo.SenderUID++
		},
		"current-unavailable": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.Available = false
		},
		"current-errno": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.Errno = 1
		},
		"current-error": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.Error = "unavailable"
		},
		"current-task": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.TID++
		},
		"pending": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.Pending = apkRemovalBootstrapSignalMask
		},
		"shared-pending": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.SharedPending = 1
		},
		"blocked": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.Blocked = 1
		},
		"ignored": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.Ignored = apkRemovalBootstrapSignalMask
		},
		"caught": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.Caught = apkRemovalBootstrapSignalMask
		},
		"missing-registers": func(_ *apkRemovalFamilyLockBoundary, o *apkRemovalNativeWaitRefusalObservation, _ *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			o.Registers.Available = false
		},
		"changed-current-registers": func(_ *apkRemovalFamilyLockBoundary, _ *apkRemovalNativeWaitRefusalObservation, c *apkRemovalNativeExecSignals, _ *unix.PtraceRegs) {
			c.Registers.RIP++
		},
	}
	b, o, c, r := apkBootstrapSignalPredicateFixture()
	if !b.matchesBootstrapSignal(o, c, r) {
		t.Fatal("exact data predicate did not match")
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			b, o, c, r := apkBootstrapSignalPredicateFixture()
			change(b, &o, &c, &r)
			if b.matchesBootstrapSignal(o, c, r) {
				t.Fatal("mismatched bootstrap signal admitted")
			}
		})
	}
	for _, field := range []string{"Pending", "SharedPending", "Blocked", "Ignored", "Caught"} {
		t.Run("original-"+field, func(t *testing.T) {
			b, o, c, r := apkBootstrapSignalPredicateFixture()
			value := reflect.ValueOf(&b.bootstrapSignal.execSignals).Elem().FieldByName(field)
			value.SetUint(value.Uint() ^ 1)
			b.execSignals = b.bootstrapSignal.execSignals
			o.ExecSignals = b.execSignals
			if b.matchesBootstrapSignal(o, c, r) {
				t.Fatal("changed original EXEC mask admitted")
			}
		})
	}
	for i := 0; i < reflect.TypeOf(r).NumField(); i++ {
		field := reflect.TypeOf(r).Field(i).Name
		t.Run("register-"+field, func(t *testing.T) {
			b, o, c, r := apkBootstrapSignalPredicateFixture()
			value := reflect.ValueOf(&r).Elem().FieldByName(field)
			value.SetUint(value.Uint() ^ 1)
			if b.matchesBootstrapSignal(o, c, r) {
				t.Fatal("changed complete AMD64 register admitted")
			}
		})
	}
}
