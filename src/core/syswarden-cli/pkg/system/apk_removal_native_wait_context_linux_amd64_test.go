//go:build linux && amd64

package system

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalNativeWaitSignalInfoPreservesDefinedKernelFields(t *testing.T) {
	var raw [128]byte
	for i := range raw {
		raw[i] = 0xa5
	}
	binary.LittleEndian.PutUint32(raw[0:4], uint32(unix.SIGURG))
	binary.LittleEndian.PutUint32(raw[4:8], 0)
	if _, err := binary.Encode(raw[8:12], binary.LittleEndian, int32(-6)); err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(raw[16:20], 12345)
	binary.LittleEndian.PutUint32(raw[20:24], 1000)
	got := decodeAPKRemovalNativeWaitSignalInfo(raw, 0)
	if !got.Available || got.Errno != 0 || got.Signal != int32(unix.SIGURG) || got.SignalErrno != 0 || got.Code != -6 || !got.SenderDefined || got.SenderPID != 12345 || got.SenderUID != 1000 {
		t.Fatal("defined TGKILL kernel fields changed", got)
	}
	binary.LittleEndian.PutUint32(raw[8:12], 128)
	got = decodeAPKRemovalNativeWaitSignalInfo(raw, 0)
	if !got.Available || got.Code != 128 || got.SenderDefined || got.SenderPID != 0 || got.SenderUID != 0 {
		t.Fatal("kernel-specific union bytes were interpreted as a sender", got)
	}
	got = decodeAPKRemovalNativeWaitSignalInfo(raw, unix.EPERM)
	if got != (apkRemovalNativeWaitSignalInfo{Errno: uint64(unix.EPERM)}) {
		t.Fatal("failed kernel observation exposed undefined buffer bytes", got)
	}
}

func TestAPKRemovalNativeExecSignalStatusIsExactAndReadOnlyData(t *testing.T) {
	raw := "Name:\tprivate-fixture\nSigPnd:\t0000000000400000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000002\nSigIgn:\t0000000000000004\nSigCgt:\t0000000000000008\n"
	got, err := parseAPKRemovalNativeExecSignals([]byte(raw))
	if err != nil || !got.Available || got.Pending != uint64(1)<<uint(unix.SIGURG-1) || got.SharedPending != 0 || got.Blocked != 2 || got.Ignored != 4 || got.Caught != 8 {
		t.Fatal("actual proc signal-mask fields changed", got, err)
	}
	for _, bad := range []string{raw + "SigPnd:\t0000000000400000\n", strings.Replace(raw, "SigPnd:\t0000000000400000\n", "", 1), strings.Replace(raw, "0000000000400000", "400000", 1), strings.Replace(raw, "0000000000400000", "000000000040000A", 1), strings.TrimSuffix(raw, "\n")} {
		if _, err := parseAPKRemovalNativeExecSignals([]byte(bad)); err == nil {
			t.Fatal("ambiguous proc signal-mask diagnostic was accepted")
		}
	}
}

func TestAPKRemovalNativeWaitContextRemainsPrivateValueCopy(t *testing.T) {
	e := newAPKRemovalNativeWaitRefusal(12345, unix.WaitStatus(int(unix.SIGURG)<<8|0x7f), 1).(*apkRemovalNativeWaitRefusal)
	e.observation.ExecSignals = apkRemovalNativeExecSignals{TID: 12345, Available: true, Pending: 1 << 22}
	e.observation.SignalInfo = apkRemovalNativeWaitSignalInfo{Available: true, Signal: int32(unix.SIGURG), Code: -6, SenderDefined: true, SenderPID: 12345}
	e.observation.Registers = apkRemovalNativeWaitRegisters{Available: true, RIP: 0x400080, OriginalRAX: unix.SYS_EXECVE}
	var refused *apkRemovalNativeWaitRefusal
	if !errors.As(errors.Join(errors.New("cleanup retained"), e), &refused) {
		t.Fatal("private kernel context lost through cleanup")
	}
	copy := refused.observationCopy()
	copy.ExecSignals.Pending = 0
	copy.SignalInfo.SenderPID = 42
	copy.Registers.RIP = 0
	if refused.observationCopy().ExecSignals.Pending != 1<<22 || refused.observationCopy().SignalInfo.SenderPID != 12345 || refused.observationCopy().Registers.RIP != 0x400080 {
		t.Fatal("diagnostic copy changed original kernel context")
	}
	for _, text := range []string{fmt.Sprint(e), fmt.Sprintf("%+v", e), fmt.Sprintf("%#v", e)} {
		if text != e.Error() || strings.Contains(text, "12345") {
			t.Fatal("normal error formatting exposed private kernel context")
		}
	}
}
