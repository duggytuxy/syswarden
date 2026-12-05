//go:build linux && amd64

package system

import "golang.org/x/sys/unix"

// This records the actual first refused wait without granting a resume or
// signal exception. Normal formatting retains the existing generic message.
type apkRemovalNativeWaitRefusal struct {
	observation apkRemovalNativeWaitRefusalObservation
}

type apkRemovalNativeWaitRefusalObservation struct {
	Schema              string                         `json:"schema"`
	TID                 int                            `json:"tid"`
	Status              uint32                         `json:"status"`
	Signal              int                            `json:"signal"`
	Event               int                            `json:"event"`
	Sequence            uint64                         `json:"sequence"`
	ExecSignals         apkRemovalNativeExecSignals    `json:"exec_signals"`
	SignalInfo          apkRemovalNativeWaitSignalInfo `json:"signal_info"`
	Registers           apkRemovalNativeWaitRegisters  `json:"registers"`
	ExecTailPending     bool                           `json:"exec_tail_pending"`
	SyscallEntryPending bool                           `json:"syscall_entry_pending"`
}

func (e *apkRemovalNativeWaitRefusal) Error() string {
	return "APK native pre-lock trace received an unreviewed signal, birth, exec or exit"
}

func (e *apkRemovalNativeWaitRefusal) GoString() string { return e.Error() }

func (e *apkRemovalNativeWaitRefusal) observationCopy() apkRemovalNativeWaitRefusalObservation {
	return e.observation
}

func newAPKRemovalNativeWaitRefusal(tid int, status unix.WaitStatus, sequence uint64) error {
	return &apkRemovalNativeWaitRefusal{observation: apkRemovalNativeWaitRefusalObservation{
		Schema: "syswarden-apk-native-wait-refusal/v2", TID: tid,
		Status: uint32(status), Signal: int(status.StopSignal()),
		Event: int(status) >> 16, Sequence: sequence,
	}}
}
