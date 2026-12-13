//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// This custody contains process handles and an immutable original snapshot,
// deliberately no native lock OFD. It can observe a lost keeper without hiding
// that loss behind another owner of the original lock. Caller-supplied launch
// identities and the complete traced family still require independent custody.
// No observation here acknowledges a hook, repairs files or clears recovery debt.
type apkRemovalKeeperRecovery struct {
	host           string
	plan           apkRemovalBarrierPlan
	handles        []*os.File
	snapshot       *os.File
	closed, failed bool
}

type apkRemovalKeeperRecoveryObservation struct {
	PlanSHA256            string `json:"plan_sha256"`
	OriginalHandlesReaped int    `json:"original_handles_reaped"`
	BootID                string `json:"boot_id"`
	WorldSHA256           string `json:"world_sha256"`
	DatabaseSHA256        string `json:"database_sha256"`
}

type apkRemovalKeeperRecoveryLease struct {
	lock        *apkDatabaseLock
	Observation apkRemovalKeeperRecoveryObservation
}

func (l *apkRemovalKeeperRecoveryLease) Close() error {
	if l == nil || l.lock == nil {
		return nil
	}
	v := l.lock
	l.lock = nil
	return v.Close()
}

func (c *apkRemovalKeeperRecovery) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	var result error
	for _, f := range c.handles {
		result = errors.Join(result, f.Close())
	}
	if c.snapshot != nil {
		result = errors.Join(result, c.snapshot.Close())
	}
	return result
}

// Capture the exact four original roles while they are alive: original direct
// child keeper, its supervisor, native APK and the first-hook helper. A missing
// or foreign role cannot be reconstructed by searching numeric PIDs later.
func captureAPKRemovalKeeperRecovery(ctx context.Context, host string, plan apkRemovalBarrierPlan, snapshot *os.File, keeper, helper apkNativeProcess, handles []*os.File) (kept *apkRemovalKeeperRecovery, result error) {
	if ctx == nil || ctx.Err() != nil || snapshot == nil || len(handles) != 4 || keeper.ParentPID != os.Getpid() || plan.Supervisor.ParentPID != keeper.PID || plan.Native.ParentPID != plan.Supervisor.PID || helper.ParentPID != plan.Native.PID || helper.Executable != plan.Helper {
		return nil, errors.New("APK keeper recovery lacks the complete original role binding")
	}
	if _, err := apkRemovalBarrierPlanDigest(plan); err != nil {
		return nil, err
	}
	roles := []apkNativeProcess{keeper, plan.Supervisor, plan.Native, helper}
	seen := map[int]bool{}
	for _, role := range roles {
		if role.PID <= 1 || seen[role.PID] {
			return nil, errors.New("APK keeper recovery roles are absent or overlap")
		}
		seen[role.PID] = true
	}
	// Deep-copy slice-bearing proposal state; subsequent caller changes cannot
	// silently change recovery's expected lock ancestry, hooks or original plan.
	raw, err := apkExecutionJSON(plan)
	if err != nil {
		return nil, err
	}
	c := &apkRemovalKeeperRecovery{host: host}
	if err = json.Unmarshal(raw, &c.plan); err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, c.Close())
			kept = nil
		}
	}()
	for i, handle := range handles {
		f, e := duplicateAPKRemovalProcessHandle(ctx, handle, roles[i])
		if e != nil {
			return nil, e
		}
		c.handles = append(c.handles, f)
	}
	if snapshot.Fd() > 1<<31-1 {
		return nil, errors.New("APK keeper original snapshot is closed")
	}
	fd, err := unix.FcntlInt(snapshot.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	c.snapshot = os.NewFile(uintptr(fd), "apk-keeper-original-snapshot")
	if _, err = readAPKRemovalOriginalSnapshot(c.snapshot, c.plan.SnapshotSHA256, c.plan.Original); err != nil {
		return nil, err
	}
	// The original native lock must be held during capture. No duplicate OFD is
	// retained here, so this component cannot mask a later keeper-loss window.
	if _, err = observeAPKRemovalDescriptorFlock(ctx, host, c.plan.Native, &c.plan.Lock); err != nil {
		return nil, err
	}
	for i, role := range roles {
		if err = validateAPKRemovalProcessHandle(ctx, c.handles[i], role); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Observe only after every captured original handle reports kernel reaping. An acquired
// lease excludes cooperative native transactions while exact original database
// and world bytes are compared. A changed state is refused, never overwritten.
// This does not prove unknown-family absence, payload recovery,
// durable journal closure or successful product removal. The caller must keep
// the lease until its separate applicable recovery checks and record are done.
func (c *apkRemovalKeeperRecovery) Observe(ctx context.Context) (lease *apkRemovalKeeperRecoveryLease, result error) {
	if c == nil || c.closed || c.failed || ctx == nil || len(c.handles) != 4 || c.snapshot == nil {
		return nil, errors.New("APK keeper recovery custody is absent, closed or refused")
	}
	c.failed = true
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	exited := func() error {
		for _, f := range c.handles {
			dead, e := apkRemovalOriginalProcessReaped(ctx, f)
			if e != nil || !dead {
				return errors.Join(errors.New("APK keeper recovery still has a live, unreaped or unproven original process"), e)
			}
		}
		return nil
	}
	if err := exited(); err != nil {
		return nil, err
	}
	original, err := readAPKRemovalOriginalSnapshot(c.snapshot, c.plan.SnapshotSHA256, c.plan.Original)
	if err != nil {
		return nil, err
	}
	lock, err := openAPKDatabaseLock(ctx, c.host, &c.plan.Lock, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, lock.Close())
			lease = nil
		}
	}()
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != c.plan.Original.BootID {
		return nil, errors.Join(errors.New("APK keeper recovery original boot differs"), err)
	}
	_, world, err := apkLauncherReadFile(ctx, lock.root, "etc/apk/world", apkRemovalSnapshotWorldLimit, 0, true)
	if err != nil || !bytes.Equal(world, original.World) {
		return nil, errors.Join(errors.New("APK keeper loss changed original world; retain recovery evidence"), err)
	}
	_, database, err := apkLauncherReadFile(ctx, lock.root, "lib/apk/db/installed", maximumAPKInstalledDatabaseSize, 0, true)
	if err != nil || !bytes.Equal(database, original.Database) {
		return nil, errors.Join(errors.New("APK keeper loss changed original database; retain recovery evidence"), err)
	}
	hooks, err := captureAPKRemovalHooks(ctx, c.host, &c.plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &c.plan.Hooks) {
		return nil, errors.Join(errors.New("APK keeper loss changed original hook inventory"), err)
	}
	if err = lock.Revalidate(ctx); err != nil {
		return nil, err
	}
	if err = exited(); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	digest, err := apkRemovalBarrierPlanDigest(c.plan)
	if err != nil {
		return nil, err
	}
	return &apkRemovalKeeperRecoveryLease{lock: lock, Observation: apkRemovalKeeperRecoveryObservation{digest, len(c.handles), boot, apkTransitionDigest(world), apkTransitionDigest(database)}}, nil
}

func observeAPKRemovalKeeperBoot() (value string, result error) {
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, proc.Close()) }()
	anchor, err := proc.Open(".")
	if err != nil {
		return "", err
	}
	var fs unix.Statfs_t
	err = unix.Fstatfs(int(anchor.Fd()), &fs)
	closed := anchor.Close()
	if err != nil || closed != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return "", errors.Join(errors.New("APK keeper boot requires kernel procfs"), err, closed)
	}
	raw, err := readBoundedFirewallRemovalProcFile(proc, "sys/kernel/random/boot_id", 64)
	if err != nil {
		return "", err
	}
	boot := strings.TrimSpace(string(raw))
	if !apkRemovalBootIDPattern.MatchString(boot) {
		return "", errors.New("APK keeper boot identity is malformed")
	}
	return boot, nil
}

// Keep each nonblocking observation finite even under repeated signal delivery.
// This is a syscall attempt limit, independent of the outer cleanup deadline.
const apkKeeperObservationAttempts = 8

// A readable pidfd alone also describes an unreaped zombie. Require POLLHUP on
// the retained original process handle, so a former parent's completed reap is
// accepted without inventing a wait status or reopening a numeric PID.
// Linux documents this distinction in pidfd_open(2).
func apkRemovalOriginalProcessReaped(ctx context.Context, handle *os.File) (bool, error) {
	if ctx == nil {
		return false, errors.New("APK reaping observation requires its caller context")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if handle == nil {
		return false, errors.New("APK original reaping handle is absent")
	}
	fd := handle.Fd()
	if fd > 1<<31-1 {
		return false, errors.New("APK original reaping handle is absent or closed")
	}
	reaped, err := pollAPKKeeperReaped(ctx, int32(fd), unix.Poll)
	runtime.KeepAlive(handle)
	return reaped, err
}

func pollAPKKeeperReaped(ctx context.Context, fd int32, poll func([]unix.PollFd, int) (int, error)) (bool, error) {
	events, err := pollAPKKeeperExit(ctx, fd, poll)
	if err != nil || events == 0 {
		return false, err
	}
	if events&unix.POLLIN == 0 {
		return false, errors.New("APK reaping observation lacks process exit readiness")
	}
	return events&unix.POLLHUP != 0, nil
}

// Lock custody needs proof of exit only. The reaping check separately requires
// both readiness and hangup. Neither consumer can accept stale output.
func pollAPKKeeperExit(ctx context.Context, fd int32, poll func([]unix.PollFd, int) (int, error)) (int16, error) {
	if ctx == nil {
		return 0, errors.New("APK exit observation requires its caller context")
	}
	ready := make([]unix.PollFd, 1)
	for range apkKeeperObservationAttempts {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		// Failed calls do not supply valid event bits. Restore the exact
		// descriptor and request even when the previous result looked final.
		ready[0] = unix.PollFd{Fd: fd, Events: unix.POLLIN}
		n, err := poll(ready, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		events := ready[0].Revents
		if n == 0 && events == 0 {
			return 0, nil
		}
		if n != 1 || events & ^int16(unix.POLLIN|unix.POLLHUP) != 0 || events == 0 {
			return 0, errors.New("APK process descriptor observation is invalid or ambiguous")
		}
		return events, nil
	}
	return 0, unix.EINTR
}
