//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux UAPI CLD exit codes are fixed in asm-generic/siginfo.h.
const (
	apkRemovalChildExited = 1
	apkRemovalChildKilled = 2
	apkRemovalChildDumped = 3
)

// These are actual exit-wait observations, never live native phase authority.
// The original exec.Cmd exclusively owns the excluded supervisor's wait.
type apkRemovalAdoptedChildReceipt struct {
	PID      int    `json:"pid"`
	Start    uint64 `json:"start"`
	WaitCode int32  `json:"wait_code"`
	Reaped   bool   `json:"reaped"`
}

// Only the disposable original keeper calls this while its one original
// supervisor is closing. The keeper has no other child-producing goroutine.
// A child can be consumed only through its bound pidfd after the kernel proves
// that it is our own untraced zombie. No live process is signaled or awaited.
func drainAPKRemovalKeeperAdopted(ctx context.Context, supervisorPID int, supervisorHandle *os.File) (receipts []apkRemovalAdoptedChildReceipt, result error) {
	if ctx == nil || ctx.Err() != nil || supervisorPID <= 1 || supervisorPID == os.Getpid() || supervisorHandle == nil {
		return nil, errors.New("APK adopted-child drain lacks original supervisor exclusion")
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("APK adopted-child drain requires a finite original cleanup context")
	}
	var subreaper int32
	if err := unix.Prctl(unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&subreaper)), 0, 0, 0); err != nil || subreaper != 1 { // #nosec G103 -- PR_GET_CHILD_SUBREAPER synchronously writes one Linux int to this live int32.
		return nil, errors.Join(errors.New("APK adopted-child drain requires its actual disposable subreaper"), err)
	}
	if dead, err := apkRemovalOriginalProcessReaped(ctx, supervisorHandle); err != nil || dead {
		return nil, err
	}
	actual, _, err := apkRemovalFamilyPidfdTarget(int(supervisorHandle.Fd()))
	if err != nil || actual != supervisorPID {
		dead, reapErr := apkRemovalOriginalProcessReaped(ctx, supervisorHandle)
		if reapErr == nil && dead {
			return nil, nil
		}
		return nil, errors.Join(errors.New("APK adopted-child drain supervisor handle differs"), err, reapErr)
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	threads, err := readAPKRemovalFamilyTasks(os.Getpid())
	if err != nil {
		return nil, err
	}
	candidates := map[int]bool{}
	for _, thread := range threads {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := readBoundedFirewallRemovalProcFile(proc, "self/task/"+strconv.Itoa(thread)+"/children", 4096)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, field := range strings.Fields(string(raw)) {
			pid, err := strconv.Atoi(field)
			if err != nil || pid <= 1 || strconv.Itoa(pid) != field {
				return nil, errors.New("APK adopted-child kernel inventory is malformed")
			}
			if pid == supervisorPID {
				continue
			}
			candidates[pid] = true
			if len(candidates) > 128 {
				return nil, errors.New("APK adopted-child inventory exceeds original cleanup bound")
			}
		}
	}
	ordered := make([]int, 0, len(candidates))
	for pid := range candidates {
		ordered = append(ordered, pid)
	}
	sort.Ints(ordered)
	for _, pid := range ordered {
		if err := ctx.Err(); err != nil {
			return receipts, err
		}
		before, err := readAPKRemovalFamilyTask(pid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return receipts, err
		}
		if before.TGID != pid || before.Parent != os.Getpid() || before.State != "Z" || before.Tracer != 0 {
			continue
		}
		fd, err := unix.PidfdOpen(pid, 0)
		if errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return receipts, err
		}
		row, err := reapAPKRemovalAdoptedZombie(ctx, supervisorPID, before, fd)
		closeErr := unix.Close(fd)
		if err != nil || closeErr != nil {
			return receipts, errors.Join(err, closeErr)
		}
		if row.Reaped {
			receipts = append(receipts, row)
		}
	}
	return receipts, ctx.Err()
}

func reapAPKRemovalAdoptedZombie(ctx context.Context, excluded int, original apkRemovalFamilyStatus, fd int) (apkRemovalAdoptedChildReceipt, error) {
	var empty apkRemovalAdoptedChildReceipt
	if ctx == nil || ctx.Err() != nil || original.TID <= 1 || original.TID == excluded || original.TGID != original.TID || original.Parent != os.Getpid() || original.State != "Z" || original.Tracer != 0 || original.Start == 0 {
		return empty, errors.New("APK adopted-child wait lacks an original untraced zombie")
	}
	entry, rangeErr := apkRemovalPollFD(fd, unix.POLLIN)
	if rangeErr != nil {
		return empty, rangeErr
	}
	target, _, err := apkRemovalFamilyPidfdTarget(fd)
	if err != nil || target != original.TID {
		return empty, errors.Join(errors.New("APK adopted-child pidfd target differs"), err)
	}
	current, err := readAPKRemovalFamilyTask(original.TID)
	if err != nil || current.TID != original.TID || current.TGID != original.TGID || current.Start != original.Start || current.Parent != original.Parent || current.State != "Z" || current.Tracer != 0 {
		return empty, errors.Join(errors.New("APK adopted-child identity changed before exact exit wait"), err)
	}
	info, err := waitAPKKeeperAdoptedExit(ctx, fd, unix.Waitid)
	if err != nil {
		return empty, err
	}
	if info.Signo == 0 {
		return empty, nil
	}
	if info.Signo != int32(unix.SIGCHLD) || info.Code != apkRemovalChildExited && info.Code != apkRemovalChildKilled && info.Code != apkRemovalChildDumped {
		return empty, errors.New("APK adopted-child exact wait returned an unexpected signal class")
	}
	// The wait has already consumed this exit. Only repeat the observation.
	reaped, err := pollAPKKeeperReaped(ctx, entry.Fd, unix.Poll)
	if err != nil || !reaped {
		return empty, errors.Join(errors.New("APK adopted-child exact exit wait did not prove original reaping"), err)
	}
	return apkRemovalAdoptedChildReceipt{PID: original.TID, Start: original.Start, WaitCode: info.Code, Reaped: true}, nil
}

// Wait only for the bound, verified zombie. Do not retry an empty successful
// wait, an ambiguous result, or an error other than a direct interruption.
func waitAPKKeeperAdoptedExit(ctx context.Context, fd int, wait func(int, int, *unix.Siginfo, int, *unix.Rusage) error) (unix.Siginfo, error) {
	for range apkKeeperObservationAttempts {
		if err := ctx.Err(); err != nil {
			return unix.Siginfo{}, err
		}
		var info unix.Siginfo
		err := wait(unix.P_PIDFD, fd, &info, unix.WEXITED|unix.WNOHANG, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return unix.Siginfo{}, err
		}
		return info, nil
	}
	return unix.Siginfo{}, unix.EINTR
}
