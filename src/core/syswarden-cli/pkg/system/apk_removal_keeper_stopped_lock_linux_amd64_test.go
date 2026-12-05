//go:build linux && amd64

package system

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func apkRemovalKeeperStoppedTaskFixture() ([]byte, []byte, apkNativeProcess) {
	native := apkNativeProcess{PID: 111, ParentPID: 222, Start: 333}
	fields := []string{"t", "222", "111", "110"}
	for len(fields) < 19 {
		fields = append(fields, "0")
	}
	fields = append(fields, "333")
	stat := []byte("111 (apk) " + strings.Join(fields, " ") + "\n")
	status := []byte("Name:\tapk\nTgid:\t111\nTracerPid:\t223\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n")
	return stat, status, native
}

// These are deliberate parser inputs, not original native observations. A
// successful parse never creates a keeper launch, a pidfd or a stop owner.
func TestAPKRemovalKeeperStoppedTaskRequiresExactTracePhase(t *testing.T) {
	stat, status, native := apkRemovalKeeperStoppedTaskFixture()
	if value, err := parseAPKRemovalKeeperStoppedTask(stat, status, native, 223); err != nil || value.State != "t" || value.TGID != native.PID || value.Parent != native.ParentPID || value.Start != native.Start || value.Tracer != 223 {
		t.Fatal("exact inert stopped-task parser input was refused", value, err)
	}
	// An inherited session belonging to PID 1 is legitimate. The parent
	// remains bound independently to the exact original supervisor.
	initSession := strings.Replace(string(stat), ") t 222 111 110 ", ") t 222 111 1 ", 1)
	if _, err := parseAPKRemovalKeeperStoppedTask([]byte(initSession), status, native, 223); err != nil {
		t.Fatal("legitimate positive inherited session was refused", err)
	}
	for _, kind := range []string{"running", "group-stop", "wrong-pid", "wrong-parent", "wrong-start", "wrong-tracer", "wrong-tgid", "no-containment", "extra-filter", "duplicate-tracer", "missing-status-newline", "noncanonical-parent"} {
		t.Run(kind, func(t *testing.T) {
			changedStat, changedStatus := string(stat), string(status)
			switch kind {
			case "running":
				changedStat = strings.Replace(changedStat, ") t ", ") S ", 1)
			case "group-stop":
				changedStat = strings.Replace(changedStat, ") t ", ") T ", 1)
			case "wrong-pid":
				changedStat = strings.Replace(changedStat, "111 (", "112 (", 1)
			case "wrong-parent":
				changedStat = strings.Replace(changedStat, ") t 222 ", ") t 224 ", 1)
			case "wrong-start":
				changedStat = strings.TrimSuffix(changedStat, "333\n") + "334\n"
			case "wrong-tracer":
				changedStatus = strings.Replace(changedStatus, "TracerPid:\t223", "TracerPid:\t224", 1)
			case "wrong-tgid":
				changedStatus = strings.Replace(changedStatus, "Tgid:\t111", "Tgid:\t112", 1)
			case "no-containment":
				changedStatus = strings.Replace(changedStatus, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1)
			case "extra-filter":
				changedStatus = strings.Replace(changedStatus, "Seccomp_filters:\t1", "Seccomp_filters:\t2", 1)
			case "duplicate-tracer":
				changedStatus += "TracerPid:\t223\n"
			case "missing-status-newline":
				changedStatus = strings.TrimSuffix(changedStatus, "\n")
			case "noncanonical-parent":
				changedStat = strings.Replace(changedStat, ") t 222 ", ") t 0222 ", 1)
			}
			if _, err := parseAPKRemovalKeeperStoppedTask([]byte(changedStat), []byte(changedStatus), native, 223); err == nil {
				t.Fatal("incomplete stopped-native evidence was accepted", kind)
			}
		})
	}
}

func TestAPKRemovalKeeperStoppedLockRejectsCopiedAndMissingOwners(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if owner, err := holdAPKRemovalKeeperStoppedLock(ctx, nil); err == nil || owner != nil {
		t.Fatal("missing launch constructed partial native-lock custody")
	}
	original := &apkRemovalKeeperStoppedLock{}
	original.owner = original
	copied := &apkRemovalKeeperStoppedLock{owner: original}
	if err := copied.SendReceipt(ctx); err == nil {
		t.Fatal("copied owner sent a keeper receipt")
	}
	if original.sent || original.failed || original.closed {
		t.Fatal("copied owner changed original keeper state")
	}
	if err := copied.CloseAfterReaping(ctx); err == nil || original.closed {
		t.Fatal("copied owner closed original keeper custody")
	}
}

func TestAPKRemovalKeeperStoppedPartialFailureCannotCloseWithoutOriginalReaping(t *testing.T) {
	launch := &apkRemovalKeeperSupervisorLaunch{}
	launch.state = &apkRemovalKeeperSupervisorLaunchState{owner: launch, nativeLockAttempted: true}
	owner := &apkRemovalKeeperStoppedLock{launch: launch, failed: true}
	owner.owner = owner
	launch.state.nativeLockOwner = owner
	if err := owner.CloseAfterReaping(t.Context()); err == nil || owner.closed {
		t.Fatal("partial failure dropped custody without original supervisor reaping")
	}
	if err := owner.SendReceipt(t.Context()); err == nil || owner.sent {
		t.Fatal("failed partial owner sent a readiness receipt")
	}
}

func TestAPKRemovalKeeperStopProcInputsRemainFixedAndBounded(t *testing.T) {
	for _, name := range []string{"../stat", "exe", "environ", "fdinfo/0", "fdinfo/2", "fdinfo/03", "fdinfo/256", "fdinfo/-1", "fdinfo/" + strconv.Itoa(1<<30)} {
		if raw, err := readAPKRemovalKeeperStopProc(os.Getpid(), name, 4096); err == nil || raw != nil {
			t.Fatal("foreign proc selector was accepted", name)
		}
	}
	if raw, err := readAPKRemovalKeeperStopProc(os.Getpid(), "stat", 8193); err == nil || raw != nil {
		t.Fatal("unbounded stat request was accepted")
	}
}

func TestAPKRemovalKeeperStoppedClaimFailureRetainsOnlyItsOriginalOwner(t *testing.T) {
	launch := &apkRemovalKeeperSupervisorLaunch{}
	launch.state = &apkRemovalKeeperSupervisorLaunchState{owner: launch}
	first := &apkRemovalKeeperStoppedLock{launch: launch}
	first.owner = first
	if err := launch.claimNativeLock(t.Context(), first); err == nil {
		t.Fatal("an unlaunched command created live keeper authority")
	}
	if !launch.state.nativeLockAttempted || !launch.state.failed || launch.state.nativeLockOwner != first || !first.hasOriginalClaim() {
		t.Fatal("failed first claim discarded its original partial owner")
	}
	second := &apkRemovalKeeperStoppedLock{launch: launch}
	second.owner = second
	if err := launch.claimNativeLock(t.Context(), second); err == nil || second.hasOriginalClaim() || launch.state.nativeLockOwner != first {
		t.Fatal("second claimant replaced a failed original owner")
	}
}
