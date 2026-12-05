//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The disposable supervisor owns this tracer on one locked OS thread. The
// keeper remains its parent and owns native-lock retention. No method here
// acknowledges a package hook or authorizes native removal.
type apkRemovalFamilyStatus struct {
	TID        int    `json:"tid"`
	TGID       int    `json:"tgid"`
	Parent     int    `json:"parent"`
	Group      int    `json:"group"`
	Session    int    `json:"session"`
	Start      uint64 `json:"start"`
	State      string `json:"state"`
	Tracer     int    `json:"tracer"`
	NoNewPrivs int    `json:"no_new_privs"`
	Seccomp    int    `json:"seccomp"`
	Filters    int    `json:"filters"`
}

type apkRemovalFamilyEvent struct {
	TID     int    `json:"tid"`
	Status  uint32 `json:"status"`
	Kind    string `json:"kind"`
	Message uint64 `json:"message,omitempty"`
}

type apkRemovalFamilyTask struct {
	Identity   apkRemovalFamilyStatus `json:"identity"`
	Initial    bool                   `json:"initial"`
	Announced  bool                   `json:"announced"`
	Stopped    bool                   `json:"stopped"`
	WaitingFor int                    `json:"waiting_for,omitempty"`
	Terminal   string                 `json:"terminal,omitempty"`
}

type apkRemovalFamilyRecord struct {
	Root                   int                         `json:"root"`
	Tracer                 int                         `json:"tracer"`
	Options                uint64                      `json:"options"`
	Initial                []apkRemovalFamilyStatus    `json:"initial"`
	Events                 []apkRemovalFamilyEvent     `json:"events"`
	History                []apkRemovalFamilyTask      `json:"history"`
	RootExit               int                         `json:"root_exit"`
	GroupStops             int                         `json:"group_stops"`
	NonleaderExecs         int                         `json:"nonleader_execs"`
	Births                 int                         `json:"births"`
	OriginalGroups         []int                       `json:"original_groups"`
	OriginalGroupStarts    map[int]uint64              `json:"original_group_starts"`
	BootstrapGateReleased  bool                        `json:"bootstrap_gate_released"`
	OutputBeforeRelease    string                      `json:"output_before_release"`
	OriginalGroupsReaped   bool                        `json:"original_groups_reaped"`
	WaitChildrenExhausted  bool                        `json:"wait_children_exhausted"`
	CleanupComplete        bool                        `json:"cleanup_complete"`
	NaturalClosureComplete bool                        `json:"natural_closure_complete"`
	Completed              bool                        `json:"completed"`
	RefusalBoundary        string                      `json:"refusal_boundary,omitempty"`
	CleanupEmergency       []apkRemovalFamilyEmergency `json:"cleanup_emergency,omitempty"`
	CleanupObserved        []apkRemovalFamilyStatus    `json:"cleanup_observed,omitempty"`
	CleanupTerminal        []apkRemovalFamilyEvent     `json:"cleanup_terminal,omitempty"`
	Error                  string                      `json:"error,omitempty"`
}

func readAPKRemovalFamilyTask(tid int) (apkRemovalFamilyStatus, error) {
	var value apkRemovalFamilyStatus
	if tid <= 1 {
		return value, errors.New("invalid trace task")
	}
	raw, err := readAPKRemovalFamilyProc(tid, "stat", 8192)
	if err != nil {
		return value, err
	}
	text := string(raw)
	at := strings.LastIndex(text, ") ")
	if at < 0 {
		return value, errors.New("invalid trace stat")
	}
	fields := strings.Fields(text[at+2:])
	if len(fields) < 20 {
		return value, errors.New("short trace stat")
	}
	value.TID = tid
	value.State = fields[0]
	for index, target := range map[int]*int{1: &value.Parent, 2: &value.Group, 3: &value.Session} {
		parsed, err := strconv.Atoi(fields[index])
		if err != nil {
			return value, err
		}
		*target = parsed
	}
	value.Start, err = strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return value, err
	}
	raw, err = readAPKRemovalFamilyProc(tid, "status", 65536)
	if err != nil {
		return value, err
	}
	wanted := map[string]*int{"Tgid:": &value.TGID, "TracerPid:": &value.Tracer, "NoNewPrivs:": &value.NoNewPrivs, "Seccomp:": &value.Seccomp, "Seccomp_filters:": &value.Filters}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		dest, ok := wanted[f[0]]
		if !ok {
			continue
		}
		if seen[f[0]] {
			return value, errors.New("duplicate trace status")
		}
		seen[f[0]] = true
		*dest, err = strconv.Atoi(f[1])
		if err != nil {
			return value, err
		}
	}
	if len(seen) != len(wanted) || value.TGID <= 1 || value.Start == 0 {
		return value, errors.New("incomplete trace identity")
	}
	return value, nil
}

func apkRemovalFamilyPtrace(request int, tid int, data uintptr) error {
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, uintptr(request), uintptr(tid), 0, data, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func runAPKRemovalFamily(ctx context.Context, launch *apkRemovalFamilyLaunch) (record apkRemovalFamilyRecord, err error) {
	runtime.LockOSThread()
	// The controller invokes this only in its dedicated goroutine. If cleanup
	// cannot prove closure, returning with the thread still locked terminates
	// that thread when the goroutine ends and preserves PTRACE_O_EXITKILL.
	defer func() {
		if record.CleanupComplete {
			runtime.UnlockOSThread()
		}
	}()
	record.OriginalGroupStarts = map[int]uint64{}
	record.Tracer = unix.Gettid()
	record.RootExit = -1
	options := unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACEVFORK | unix.PTRACE_O_TRACECLONE | unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_TRACEEXIT | unix.PTRACE_O_EXITKILL
	record.Options = uint64(options)
	tasks := map[int]*apkRemovalFamilyTask{}
	handles := map[int]int{}
	var command *exec.Cmd
	var consumedUnretainedStop *apkRemovalFamilyStatus
	var consumedGuardedExitStop *apkRemovalFamilyStatus
	// Retain group pidfds while each original task is held by its ptrace stop.
	// Cleanup never uses a process-name match or an unbound numeric kill target.
	retain := func(value apkRemovalFamilyStatus) error {
		group, readErr := readAPKRemovalFamilyTask(value.TGID)
		if readErr != nil || group.TGID != value.TGID {
			return errors.Join(errors.New("original group identity unavailable"), readErr)
		}
		if _, ok := handles[value.TGID]; ok {
			if record.OriginalGroupStarts[value.TGID] != group.Start {
				return errors.New("numeric group identity was reused")
			}
			return nil
		}
		if len(handles) >= 64 {
			return errors.New("APK family group bound exceeded")
		}
		fd, e := unix.PidfdOpen(value.TGID, 0)
		if e != nil {
			return e
		}
		handles[value.TGID] = fd
		record.OriginalGroupStarts[value.TGID] = group.Start
		record.OriginalGroups = append(record.OriginalGroups, value.TGID)
		return nil
	}
	defer func() {
		// A keeper waiting for the first-hook result must be able to begin
		// adopted-child reaping while the tracer retains its original pidfds.
		// This notification carries only the trace outcome, never cleanup proof.
		if launch != nil && launch.traceEnding != nil {
			cause := err
			if cause == nil {
				cause = errors.New("APK family trace ended")
			}
			launch.traceEnding(cause)
		}
		if err != nil {
			record.Error = err.Error()
		}
		if command == nil || command.Process == nil {
			record.CleanupComplete = true
			return
		}
		if err == nil {
			natural := len(handles) > 0
			for _, fd := range handles {
				entry, rangeErr := apkRemovalPollFD(fd, unix.POLLIN)
				if rangeErr != nil {
					natural = false
					continue
				}
				poll := []unix.PollFd{entry}
				count, probeErr := unix.Poll(poll, 0)
				if probeErr != nil || count != 1 || poll[0].Revents&(unix.POLLIN|unix.POLLHUP) != unix.POLLIN|unix.POLLHUP {
					natural = false
				}
			}
			var terminal unix.WaitStatus
			terminalPID, terminalErr := unix.Wait4(-1, &terminal, unix.WALL|unix.WNOTHREAD|unix.WNOHANG, nil)
			if terminalPID != -1 || !errors.Is(terminalErr, unix.ECHILD) {
				natural = false
			}
			record.NaturalClosureComplete = natural
			if !natural {
				err = errors.New("normal trace completion lacks original family closure")
				record.Error = err.Error()
			}
		}
		if command != nil && command.Process != nil {
			if _, retained := handles[record.Root]; !retained {
				_ = command.Process.Kill()
			}
		}
		cleanupOK := true
		emergency := map[int]uint64{}
		deadline := time.Now().Add(4 * time.Second)
		for _, fd := range handles {
			_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
		}
		cleanupStopped := func(value apkRemovalFamilyStatus) {
			record.CleanupObserved = append(record.CleanupObserved, value)
			if fd, retained := handles[value.TGID]; retained {
				group, readErr := readAPKRemovalFamilyTask(value.TGID)
				if readErr != nil || group.Start != record.OriginalGroupStarts[value.TGID] || group.Tracer != record.Tracer {
					cleanupOK = false
					return
				}
				killErr := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
				if killErr != nil && !errors.Is(killErr, unix.ESRCH) {
					cleanupOK = false
					return
				}
			} else if start, queued := emergency[value.TGID]; queued {
				group, readErr := readAPKRemovalFamilyTask(value.TGID)
				if readErr != nil || group.Start != start || group.Tracer != record.Tracer {
					cleanupOK = false
					return
				}
			} else {
				if len(emergency) >= 128 {
					cleanupOK = false
					return
				}
				receipt, killErr := killAPKRemovalFamilyStoppedGroup(value, record.Tracer)
				record.CleanupEmergency = append(record.CleanupEmergency, receipt)
				if killErr != nil || !receipt.SignalQueued {
					cleanupOK = false
					return
				}
				emergency[value.TGID] = receipt.Group.Start
			}
			// SIGKILL is already queued independently of ptrace injection.
			// CONT only releases a possible exit-event stop; it passes no signal.
			if resumeErr := apkRemovalFamilyPtrace(unix.PTRACE_CONT, value.TID, 0); resumeErr != nil && !errors.Is(resumeErr, unix.ESRCH) {
				cleanupOK = false
			}
		}
		if consumedUnretainedStop != nil {
			cleanupStopped(*consumedUnretainedStop)
		}
		if consumedGuardedExitStop != nil {
			cleanupStopped(*consumedGuardedExitStop)
		}
		for time.Now().Before(deadline) {
			var status unix.WaitStatus
			tid, e := unix.Wait4(-1, &status, unix.WALL|unix.WNOTHREAD|unix.WNOHANG, nil)
			if errors.Is(e, unix.ECHILD) {
				record.WaitChildrenExhausted = true
				break
			}
			if e != nil && !errors.Is(e, unix.EINTR) {
				break
			}
			if tid == 0 {
				time.Sleep(time.Millisecond)
				continue
			}
			if status.Exited() || status.Signaled() {
				record.CleanupTerminal = append(record.CleanupTerminal, apkRemovalFamilyEvent{TID: tid, Status: uint32(status), Kind: "cleanup-terminal"})
			}
			if status.Stopped() {
				value, e := readAPKRemovalFamilyTask(tid)
				if e == nil && value.Tracer == record.Tracer {
					cleanupStopped(value)
				} else {
					cleanupOK = false
				}
			}
		}
		// ECHILD accounts only for this tracer thread's waits. The outside keeper
		// can still own the adopted original descendant's final wait. Retain every
		// original handle until it proves reaping, within the same cleanup budget.
		if record.WaitChildrenExhausted {
			reapErr := waitAPKRemovalFamilyReaped(handles, deadline)
			record.OriginalGroupsReaped = reapErr == nil
			if reapErr != nil {
				err = errors.Join(err, reapErr)
			}
		}
		for _, fd := range handles {
			_ = unix.Close(fd)
		}
		if command != nil && command.Process != nil {
			_ = command.Process.Release()
		}
		for group := range emergency {
			found := 0
			for _, terminal := range record.CleanupTerminal {
				if terminal.TID == group {
					found++
					status := unix.WaitStatus(terminal.Status)
					if !status.Signaled() || status.Signal() != unix.SIGKILL {
						cleanupOK = false
					}
				}
			}
			if found != 1 {
				cleanupOK = false
			}
		}
		record.CleanupComplete = record.OriginalGroupsReaped && record.WaitChildrenExhausted && cleanupOK
		if !record.CleanupComplete {
			err = errors.Join(err, errors.New("APK family cleanup incomplete"))
			record.Error = err.Error()
		}
		record.Completed = err == nil && record.CleanupComplete
	}()
	if ctx == nil || launch == nil || launch.Command == nil || launch.Command.Process != nil || launch.Command.SysProcAttr != nil || launch.Output == nil || len(launch.Command.ExtraFiles) != 0 || launch.Started == nil {
		return record, errors.New("APK family requires a fresh independently admitted child and original output descriptor")
	}
	if e := ctx.Err(); e != nil {
		return record, e
	}
	readyR, readyW, e := os.Pipe()
	if e != nil {
		return record, e
	}
	defer readyR.Close()
	defer readyW.Close()
	command = launch.Command
	output := launch.Output
	gateR, gateW, e := os.Pipe()
	if e != nil {
		return record, e
	}
	defer gateR.Close()
	defer gateW.Close()
	joinCancellation := retainNativeHookCancellation(ctx, func() {
		_ = readyR.Close()
		_ = gateW.Close()
	})
	defer joinCancellation()
	command.ExtraFiles = []*os.File{readyW, gateR}
	if launch.bootstrap != nil {
		if e := launch.bootstrap.revalidate(ctx, command); e != nil {
			return record, e
		}
		command.ExtraFiles = append(command.ExtraFiles, launch.bootstrap.source, launch.bootstrap.control, launch.bootstrap.native)
		if launch.bootstrap.profile == apkRemovalNativeLockStopProfile {
			command.ExtraFiles = append(command.ExtraFiles, launch.bootstrap.repositories.read)
		}
		command.Stdin = launch.bootstrap.input.read
	}
	command.Stdout = output
	command.Stderr = output
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if e = command.Start(); e != nil {
		return record, e
	}
	record.Root = command.Process.Pid
	rootFD, e := unix.PidfdOpen(record.Root, 0)
	if e != nil {
		return record, e
	}
	handles[record.Root] = rootFD
	rootIdentity, e := readAPKRemovalFamilyTask(record.Root)
	if e != nil {
		return record, e
	}
	record.OriginalGroupStarts[record.Root] = rootIdentity.Start
	_ = gateR.Close()
	record.OriginalGroups = append(record.OriginalGroups, record.Root)
	_ = readyW.Close()
	readyDeadline := time.Now().Add(3 * time.Second)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(readyDeadline) {
		readyDeadline = deadline
	}
	if e = readyR.SetReadDeadline(readyDeadline); e != nil {
		return record, e
	}
	var ready [1]byte
	if _, e = io.ReadFull(readyR, ready[:]); e != nil || ready[0] != 'R' {
		return record, errors.Join(errors.New("trace bootstrap not ready"), e, ctx.Err())
	}
	waitUntil := func(pid int, flags int) (int, unix.WaitStatus, error) {
		for {
			if e := ctx.Err(); e != nil {
				return 0, 0, e
			}
			var status unix.WaitStatus
			got, e := unix.Wait4(pid, &status, flags|unix.WNOHANG, nil)
			if e != nil && !errors.Is(e, unix.EINTR) {
				return got, status, e
			}
			if got > 0 {
				return got, status, nil
			}
			if launch != nil && launch.Idle != nil && record.BootstrapGateReleased {
				if e := launch.Idle(record, tasks, handles); e != nil {
					return 0, 0, e
				}
			}
			time.Sleep(time.Millisecond)
		}
	}
	_, status, e := waitUntil(record.Root, unix.WUNTRACED|unix.WNOTHREAD)
	if e != nil || !status.Stopped() || status.StopSignal() != unix.SIGSTOP {
		return record, errors.Join(errors.New("bootstrap group stop missing"), e)
	}
	entries, e := readAPKRemovalFamilyTasks(record.Root)
	if e != nil || len(entries) < 2 || len(entries) > 32 {
		return record, errors.Join(errors.New("bootstrap thread inventory invalid"), e)
	}
	for _, tid := range entries {
		value, e := readAPKRemovalFamilyTask(tid)
		if e != nil {
			return record, e
		}
		if value.TGID != record.Root || value.State != "T" || value.Tracer != 0 || value.NoNewPrivs != 1 || value.Seccomp != 2 || value.Filters != 1 {
			return record, fmt.Errorf("unsafe bootstrap thread")
		}
		record.Initial = append(record.Initial, value)
		tasks[tid] = &apkRemovalFamilyTask{Identity: value, Initial: true, Announced: true}
	}
	sort.Slice(record.Initial, func(i, j int) bool { return record.Initial[i].TID < record.Initial[j].TID })
	for _, value := range record.Initial {
		if e = apkRemovalFamilyPtrace(unix.PTRACE_SEIZE, value.TID, uintptr(options)); e != nil {
			return record, e
		}
	}
	for _, value := range record.Initial {
		if e = apkRemovalFamilyPtrace(unix.PTRACE_INTERRUPT, value.TID, 0); e != nil {
			return record, e
		}
	}
	for count := 0; count < len(tasks); count++ {
		tid, status, e := waitUntil(-1, unix.WALL|unix.WNOTHREAD)
		if e != nil {
			return record, e
		}
		task, ok := tasks[tid]
		if !ok || task.Stopped || !status.Stopped() || int(status)>>16 != unix.PTRACE_EVENT_STOP {
			return record, errors.New("unexpected initial seizure event")
		}
		actual, e := readAPKRemovalFamilyTask(tid)
		if e != nil || actual.Start != task.Identity.Start || actual.TGID != task.Identity.TGID || actual.Tracer != record.Tracer {
			return record, errors.Join(errors.New("initial seizure identity differs"), e)
		}
		task.Stopped = true
		record.Events = append(record.Events, apkRemovalFamilyEvent{TID: tid, Status: uint32(status), Kind: "initial-stop"})
	}
	// No user instruction resumes until the complete stopped initial thread set
	// is seized with EXITKILL and the exact set has been checked again.
	again, e := readAPKRemovalFamilyTasks(record.Root)
	if e != nil || len(again) != len(tasks) {
		return record, errors.Join(errors.New("initial task set changed"), e)
	}
	for _, tid := range again {
		if tasks[tid] == nil {
			return record, errors.New("unexpected original thread")
		}
	}
	for tid, task := range tasks {
		if e = apkRemovalFamilyPtrace(unix.PTRACE_LISTEN, tid, 0); e != nil {
			return record, e
		}
		task.Stopped = false
	}
	preRelease, e := output.Stat()
	if e != nil || preRelease.Size() != 0 {
		return record, errors.Join(errors.New("APK child emitted output before complete family custody"), e)
	}
	if written, e := gateW.Write([]byte{'G'}); e != nil || written != 1 {
		return record, errors.Join(errors.New("trace custody gate write failed"), e)
	}
	if e = gateW.Close(); e != nil {
		return record, e
	}
	record.BootstrapGateReleased = true
	record.Events = append(record.Events, apkRemovalFamilyEvent{TID: record.Root, Kind: "bootstrap-gate-release"})
	if e = unix.PidfdSendSignal(rootFD, unix.SIGCONT, nil, 0); e != nil {
		return record, e
	}
	if launch != nil {
		launch.Started <- record.Root
	}
	resume := func(tid int, signal unix.Signal) error {
		task := tasks[tid]
		if task == nil || !task.Stopped || !task.Announced || task.WaitingFor != 0 {
			return errors.New("unaccounted trace resume")
		}
		operation := unix.PTRACE_CONT
		if launch.lockBoundary != nil && launch.lockBoundary.armed {
			if launch.lockBoundary.held || tid != record.Root || signal != 0 {
				return errors.New("APK native lock boundary refuses an unadmitted resume")
			}
			operation = unix.PTRACE_SYSCALL
		}
		if e := apkRemovalFamilyPtrace(operation, tid, uintptr(signal)); e != nil {
			return e
		}
		task.Stopped = false
		return nil
	}
	for len(tasks) > 0 {
		if len(record.Events) >= 4096 || len(record.History)+len(tasks) > 128 {
			return record, errors.New("APK family ledger bound exceeded")
		}
		tid, status, e := waitUntil(-1, unix.WALL|unix.WNOTHREAD)
		if e != nil {
			return record, e
		}
		task, known := tasks[tid]
		event := int(status) >> 16
		row := apkRemovalFamilyEvent{TID: tid, Status: uint32(status)}
		if status.Exited() || status.Signaled() {
			if !known {
				return record, errors.New("unaccounted terminal trace event")
			}
			task.Terminal = "wait-exit"
			record.History = append(record.History, *task)
			delete(tasks, tid)
			row.Kind = "terminal"
			record.Events = append(record.Events, row)
			if tid == record.Root {
				if !status.Exited() || status.ExitStatus() != 0 {
					return record, fmt.Errorf("APK family original child failed: %v", status)
				}
				record.RootExit = 0
			}
			continue
		}
		if !status.Stopped() {
			return record, errors.New("unclassified trace wait status")
		}
		if !known {
			if event != unix.PTRACE_EVENT_STOP || status.StopSignal() != unix.SIGTRAP {
				return record, errors.New("unjoined newborn lacks its original stop")
			}
			value, e := readAPKRemovalFamilyTask(tid)
			if e != nil || value.Tracer != record.Tracer || value.NoNewPrivs != 1 || value.Seccomp != 2 || value.Filters != 1 {
				return record, errors.Join(errors.New("newborn trace identity differs"), e)
			}
			// A newborn remains stopped until its original parent event joins it.
			if e = retain(value); e != nil {
				record.RefusalBoundary = "consumed-newborn-stop"
				consumedUnretainedStop = &value
				return record, e
			}
			task = &apkRemovalFamilyTask{Identity: value}
			tasks[tid] = task
		}
		task.Stopped = true
		if launch.lockBoundary != nil && launch.lockBoundary.armed && (tid != record.Root || event != 0 || status.StopSignal() != unix.SIGTRAP|0x80) {
			refusal := captureAPKRemovalNativeWaitRefusal(tid, status, launch.lockBoundary.sequence, launch.lockBoundary.execSignals, launch.lockBoundary.execTail, launch.lockBoundary.entry != nil)
			disposed, disposalErr := launch.lockBoundary.consumeBootstrapSignal(ctx, record, tasks, handles, refusal)
			if disposed {
				row.Kind = "native-bootstrap-sigurg-disposed"
				row.Message = launch.lockBoundary.sequence
				record.Events = append(record.Events, row)
				if e = resume(tid, 0); e != nil {
					return record, e
				}
				continue
			}
			record.RefusalBoundary = "native-lock-unexpected-trace-event"
			return record, errors.Join(refusal, disposalErr)
		}
		switch event {
		case unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_VFORK, unix.PTRACE_EVENT_CLONE:
			if !task.Announced {
				return record, errors.New("unannounced parent event")
			}
			child, e := unix.PtraceGetEventMsg(tid)
			if e != nil || child <= 1 || child > 1<<31-1 {
				return record, errors.Join(errors.New("invalid native birth event"), e)
			}
			row.Kind = "birth"
			row.Message = uint64(child)
			record.Births++
			task.WaitingFor = int(child)
			newborn, exists := tasks[int(child)]
			if !exists {
				value, e := readAPKRemovalFamilyTask(int(child))
				if e != nil || value.Tracer != record.Tracer || value.NoNewPrivs != 1 || value.Seccomp != 2 || value.Filters != 1 {
					return record, errors.Join(errors.New("announced child identity differs"), e)
				}
				if e = retain(value); e != nil {
					record.RefusalBoundary = "parent-birth-stop"
					return record, e
				}
				newborn = &apkRemovalFamilyTask{Identity: value}
				tasks[int(child)] = newborn
			}
			if newborn.Announced {
				return record, errors.New("duplicate child birth")
			}
			if launch.lockBoundary != nil && launch.lockBoundary.firstHook != nil {
				if e = launch.lockBoundary.firstHook.acceptBirth(tid, int(child), newborn.Identity); e != nil {
					return record, e
				}
			}
			newborn.Announced = true
			if newborn.Stopped {
				task.WaitingFor = 0
				if e = resume(int(child), 0); e != nil {
					return record, e
				}
				if e = resume(tid, 0); e != nil {
					return record, e
				}
			}
		case unix.PTRACE_EVENT_STOP:
			row.Kind = "event-stop"
			if !task.Announced {
				break
			}
			if status.StopSignal() == unix.SIGTRAP {
				if e = resume(tid, 0); e != nil {
					return record, e
				}
				for parent, waiting := range tasks {
					if waiting.WaitingFor == tid {
						waiting.WaitingFor = 0
						if e = resume(parent, 0); e != nil {
							return record, e
						}
					}
				}
			} else if status.StopSignal() == unix.SIGSTOP || status.StopSignal() == unix.SIGTSTP || status.StopSignal() == unix.SIGTTIN || status.StopSignal() == unix.SIGTTOU {
				record.GroupStops++
				if e = apkRemovalFamilyPtrace(unix.PTRACE_LISTEN, tid, 0); e != nil {
					return record, e
				}
				task.Stopped = false
			} else {
				return record, errors.New("unexpected seized stop signal")
			}
		case unix.PTRACE_EVENT_EXEC:
			former, e := unix.PtraceGetEventMsg(tid)
			if e != nil || former <= 1 || former > 1<<31-1 {
				return record, errors.Join(errors.New("invalid former exec thread"), e)
			}
			old, exists := tasks[int(former)]
			if !exists || !old.Announced || old.Identity.TGID != tid {
				return record, errors.New("exec former thread is unaccounted")
			}
			row.Kind = "exec"
			row.Message = uint64(former)
			if int(former) != tid {
				record.NonleaderExecs++
			}
			// The exec event is the kernel terminal proof for disappearing sibling
			// threads. Preserve those records separately from actual wait exits.
			for other, sibling := range tasks {
				if sibling.Identity.TGID == tid {
					sibling.Terminal = "exec-collapse"
					record.History = append(record.History, *sibling)
					delete(tasks, other)
				}
			}
			value, e := readAPKRemovalFamilyTask(tid)
			if e != nil || value.Tracer != record.Tracer || value.TGID != tid || value.NoNewPrivs != 1 || value.Seccomp != 2 || value.Filters != 1 {
				return record, errors.Join(errors.New("post-exec identity differs"), e)
			}
			tasks[tid] = &apkRemovalFamilyTask{Identity: value, Announced: true, Stopped: true}
			if launch.lockBoundary != nil && launch.lockBoundary.firstHook != nil {
				handle, retained := handles[tid]
				if !retained {
					return record, errors.New("APK first-hook exec lost its original process handle")
				}
				if e = launch.lockBoundary.firstHook.acceptExec(ctx, tid, handle, value); e != nil {
					return record, e
				}
			} else if launch.lockBoundary != nil {
				if e = launch.lockBoundary.arm(ctx, record, tasks, handles); e != nil {
					return record, e
				}
				row.Kind = "native-lock-trace-exec"
				row.Message = record.Options | unix.PTRACE_O_TRACESYSGOOD
			}
			if e = resume(tid, 0); e != nil {
				return record, e
			}
		case unix.PTRACE_EVENT_EXIT:
			if launch.lockBoundary != nil && launch.lockBoundary.firstHook != nil {
				if e = launch.lockBoundary.firstHook.guardExit(tid, task.Identity); e != nil {
					// This wait stop has already been consumed. SIGKILL alone cannot
					// release an EXIT event; retain its exact task for original-pidfd
					// cleanup before the wait drain, without resuming normal work.
					value, readErr := readAPKRemovalFamilyTask(tid)
					if readErr != nil || value.Start != task.Identity.Start || value.TGID != task.Identity.TGID || value.Tracer != record.Tracer {
						return record, errors.Join(e, errors.New("APK first-hook consumed exit identity changed"), readErr)
					}
					consumedGuardedExitStop = &value
					row.Kind = "first-hook-refused-exit-stop"
					record.Events = append(record.Events, row)
					return record, e
				}
			}
			row.Kind = "exit-stop"
			if e = resume(tid, 0); e != nil {
				return record, e
			}
		case 0:
			if launch.lockBoundary != nil && launch.lockBoundary.armed {
				if e = launch.lockBoundary.handle(ctx, record, tasks, handles); e != nil {
					return record, e
				}
				row.Kind = "native-lock-syscall"
				row.Message = launch.lockBoundary.sequence
				if launch.lockBoundary.held {
					row.Kind = "native-lock-held"
					break
				}
				if e = resume(tid, 0); e != nil {
					return record, e
				}
				break
			}
			row.Kind = "signal"
			if e = resume(tid, status.StopSignal()); e != nil {
				return record, e
			}
		default:
			return record, fmt.Errorf("unreviewed trace event %d", event)
		}
		record.Events = append(record.Events, row)
	}
	if record.RootExit != 0 {
		return record, errors.New("APK family original child did not exit successfully")
	}
	return record, nil
}

// This is the final kernel reaping observation of already retained original
// pidfds. It never reopens numeric PIDs or grants authority to another process.
func waitAPKRemovalFamilyReaped(handles map[int]int, deadline time.Time) error {
	return waitAPKRemovalFamilyReapedWith(handles, deadline, unix.Poll, time.Now, time.Sleep)
}

func apkRemovalPollFD(fd int, events int16) (unix.PollFd, error) {
	if fd < 0 || fd > 1<<31-1 {
		return unix.PollFd{}, errors.New("APK poll descriptor is outside the Linux descriptor range")
	}
	return unix.PollFd{Fd: int32(fd), Events: events}, nil
}

func waitAPKRemovalFamilyReapedWith(handles map[int]int, deadline time.Time, poll func([]unix.PollFd, int) (int, error), now func() time.Time, pause func(time.Duration)) error {
	if len(handles) == 0 || len(handles) > 64 {
		return errors.New("APK family original reaping inventory differs")
	}
	fds := make([]unix.PollFd, 0, len(handles))
	for _, fd := range handles {
		entry, err := apkRemovalPollFD(fd, unix.POLLIN)
		if err != nil {
			return err
		}
		fds = append(fds, entry)
	}
	for {
		for index := range fds {
			fds[index].Revents = 0
		}
		_, err := poll(fds, 0)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return errors.Join(errors.New("APK family original reaping observation failed"), err)
		}
		all := err == nil
		for _, fd := range fds {
			if fd.Revents&(unix.POLLNVAL|unix.POLLERR) != 0 {
				return errors.New("APK family original reaping handle lost custody")
			}
			if fd.Revents&(unix.POLLIN|unix.POLLHUP) != unix.POLLIN|unix.POLLHUP {
				all = false
			}
		}
		if all {
			return nil
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return errors.New("APK family original groups remain unreaped at cleanup deadline")
		}
		delay := time.Millisecond
		if remaining < delay {
			delay = remaining
		}
		pause(delay)
	}
}
