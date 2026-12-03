//go:build linux

package system

import (
	"context"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalOriginalHandleRecord(t *testing.T) {
	valid := "pos:\t0\nflags:\t02000002\nmnt_id:\t5\nino:\t44\nPid:\t123\nNSpid:\t123\n"
	if got, err := parseAPKRemovalProcessHandleTarget([]byte(valid)); err != nil || got != 123 {
		t.Fatal(got, err)
	}
	for name, wire := range map[string]string{
		"absent": "", "ordinary-file": "pos:\t0\nflags:\t02000002\n", "dead": strings.Replace(valid, "Pid:\t123", "Pid:\t-1", 1),
		"init": strings.Replace(valid, "Pid:\t123", "Pid:\t1", 1), "zero": strings.Replace(valid, "Pid:\t123", "Pid:\t0", 1),
		"duplicate": valid + "Pid:\t123\n", "noncanonical": strings.Replace(valid, "Pid:\t123", "Pid:\t0123", 1),
		"signed": strings.Replace(valid, "Pid:\t123", "Pid:\t+123", 1), "overflow": strings.Replace(valid, "Pid:\t123", "Pid:\t2147483648", 1),
		"trailing-field": strings.Replace(valid, "Pid:\t123", "Pid:\t123 extra", 1), "missing-value": strings.Replace(valid, "Pid:\t123", "Pid:", 1),
		"no-newline": strings.TrimSuffix(valid, "\n"), "nul": valid + "\x00\n", "cr": strings.ReplaceAll(valid, "\n", "\r\n"), "oversized": valid + strings.Repeat("x", 4096) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAPKRemovalProcessHandleTarget([]byte(wire)); err == nil {
				t.Fatal("malformed or non-live process record accepted")
			}
		})
	}
}

func TestAPKRemovalOriginalHandleRefusesNonProcess(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "non-process")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	native := apkNativeProcess{PID: os.Getpid(), Start: 1}
	if kept, err := duplicateAPKRemovalProcessHandle(t.Context(), file, native); err == nil || kept != nil {
		t.Fatal("regular descriptor accepted", err)
	}
	if _, err := file.WriteString("caller still owns descriptor"); err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{nil, func() context.Context { ctx, cancel := context.WithCancel(t.Context()); cancel(); return ctx }()} {
		if err := validateAPKRemovalProcessHandle(ctx, file, native); err == nil {
			t.Fatal("missing or canceled context accepted")
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if kept, err := duplicateAPKRemovalProcessHandle(t.Context(), file, native); err == nil || kept != nil {
		t.Fatal("closed descriptor accepted", err)
	}
}

func TestAPKRemovalDescendantLockRequiresOriginalLineage(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "not-a-pidfd")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	parent := apkNativeProcess{PID: os.Getpid() + 100, ParentPID: os.Getpid(), Start: 1}
	child := apkNativeProcess{PID: os.Getpid() + 101, ParentPID: parent.PID, Start: 1}
	for _, kind := range []string{"nil-context", "canceled", "nil-binding", "wrong-parent", "wrong-native-parent", "same-pid", "nil-parent-handle", "nil-native-handle", "non-process-handles"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			p, n := parent, child
			ph, nh := file, file
			expected := &apkDatabaseLockProposal{}
			switch kind {
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-binding":
				expected = nil
			case "wrong-parent":
				p.ParentPID = 1
			case "wrong-native-parent":
				n.ParentPID = os.Getpid()
			case "same-pid":
				n.PID = p.PID
			case "nil-parent-handle":
				ph = nil
			case "nil-native-handle":
				nh = nil
			}
			if kept, err := holdAPKRemovalDescendantLock(ctx, t.TempDir(), p, ph, n, nh, expected); err == nil || kept != nil {
				t.Fatal("unbound custody accepted", err)
			}
			if _, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0); err != nil {
				t.Fatal("caller descriptor lost", err)
			}
		})
	}
}
