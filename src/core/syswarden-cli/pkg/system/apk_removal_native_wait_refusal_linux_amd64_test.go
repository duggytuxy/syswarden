//go:build linux && amd64

package system

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalWaitRefusalRetainsPrivateKernelStatus(t *testing.T) {
	status := unix.WaitStatus(unix.PTRACE_EVENT_EXIT<<16 | int(unix.SIGTRAP)<<8 | 0x7f)
	err := newAPKRemovalNativeWaitRefusal(12345, status, 42)
	var refused *apkRemovalNativeWaitRefusal
	if !errors.As(errors.Join(errors.New("cleanup retained"), err), &refused) {
		t.Fatal("actual wait refusal lost through cleanup joining")
	}
	observed := refused.observationCopy()
	if observed.TID != 12345 || observed.Status != uint32(status) || observed.Signal != int(unix.SIGTRAP) || observed.Event != unix.PTRACE_EVENT_EXIT || observed.Sequence != 42 {
		t.Fatal("kernel wait scalars changed")
	}
	for _, formatted := range []string{fmt.Sprint(err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", refused)} {
		if formatted != refused.Error() || strings.Contains(formatted, "12345") {
			t.Fatal("normal error formatting exposed private trace data")
		}
	}
	observed.TID = 67890
	if refused.observationCopy().TID != 12345 {
		t.Fatal("copied diagnostic changed the original refusal")
	}
	raw, err := json.Marshal(refused.observationCopy())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 11 {
		t.Fatal("private trace diagnostic shape changed", err)
	}
	for key := range fields {
		switch key {
		case "schema", "tid", "status", "signal", "event", "sequence", "exec_signals", "signal_info", "registers", "exec_tail_pending", "syscall_entry_pending":
		default:
			t.Fatal("unreviewed trace diagnostic field", key)
		}
	}
}
