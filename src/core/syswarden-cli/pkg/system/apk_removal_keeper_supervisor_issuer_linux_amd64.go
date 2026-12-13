//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// This connected path launches the original role, receives its exact native
// pidfd, retains the native OFD only in keeper, and returns the actual partial
// owner even on failure. It never resumes native or confirms package removal.
func startAPKRemovalKeeperStoppedNative(ctx context.Context, source *apkRemovalLaunchSource) (launch *apkRemovalKeeperSupervisorLaunch, kept *apkRemovalKeeperStoppedLock, result error) {
	launch, result = startAPKRemovalKeeperSupervisor(ctx, source)
	if result != nil {
		return launch, nil, result
	}
	kept, result = holdAPKRemovalKeeperStoppedLock(ctx, launch)
	if result != nil {
		return launch, kept, result
	}
	return launch, kept, kept.SendReceipt(ctx)
}

// Only the disposable keeper calls this issuer. Source is a real original
// signed-code/runtime owner, not a preflight package-state approval. The issuer
// starts the fixed supervisor itself and retains the original command, pidfd,
// credential channel and completion before it can issue native launch control.
// There must be no other child-creating goroutine in this keeper process.
func startAPKRemovalKeeperSupervisor(ctx context.Context, source *apkRemovalLaunchSource) (launched *apkRemovalKeeperSupervisorLaunch, result error) {
	if ctx == nil || source == nil {
		return nil, errors.New("APK keeper supervisor launch lacks original signed source")
	}
	if err := source.claim(ctx); err != nil {
		return nil, err
	}
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, right.Close()) }()
	l := &apkRemovalKeeperSupervisorLaunch{keeper: source.creator, socket: left, startup: source.startup, inputs: append([]apkRemovalRuntimeBinding(nil), source.inputs...), selected: source.selected, nativeIdentity: source.nativeIdentity, sourceIdentity: source.sourceIdentity, boot: source.boot, source: source, done: make(chan struct{})}
	l.state = &apkRemovalKeeperSupervisorLaunchState{owner: l}
	source.launch = l
	launched = l
	// Linux parent-death delivery follows the actual creator thread. Retain
	// this thread until its original supervisor and descendants are reaped.
	runtime.LockOSThread()
	l.state.ownerTID, l.state.threadLocked = unix.Gettid(), true
	defer func() {
		if result != nil {
			l.state.failed = true
			launched = l
		}
	}()
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return l, err
	}
	l.challenge, err = apkRemovalDispatchChallenge()
	if err != nil {
		return l, err
	}
	packet := apkRemovalGuardedBootstrapPacket{Schema: apkRemovalGuardedBootstrapSchema, Challenge: l.challenge, BootID: l.boot, Keeper: l.keeper, Source: l.sourceIdentity, Native: l.nativeIdentity, Selected: l.selected, Inputs: l.inputs}
	if source.preparation != nil {
		if err := source.preparation.validateSource(ctx); err != nil {
			return l, err
		}
		copy := source.preparation.record
		packet.Schema, packet.Preparation = apkRemovalPreparationGuardedBootstrapSchema, &copy
	}
	raw, err := apkExecutionJSON(packet)
	if err != nil {
		return l, err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, left, raw, nil); err != nil {
		return l, err
	}
	command := exec.Command("/proc/self/fd/3", "internal-apk-removal-role", "supervisor-lock-stop") // #nosec G204 -- Fixed original signed descriptor, role and actual keeper-owned child.
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C"}
	command.ExtraFiles = []*os.File{source.source, right, source.native}
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	l.command, l.state.command = command, command
	if err := source.check(ctx); err != nil {
		return l, err
	}
	if err := command.Start(); err != nil {
		return l, err
	}
	l.state.process = command.Process
	// Retain this original pidfd before any waiter can reap the child and
	// permit its numeric PID to be reused, including an immediate failure.
	fd, err := unix.PidfdOpen(command.Process.Pid, 0)
	go func() {
		l.waitErr = command.Wait()
		close(l.done)
	}()
	if err != nil {
		return l, err
	}
	l.supervisorHandle = os.NewFile(uintptr(fd), "apk-keeper-original-supervisor")
	l.supervisor, err = observeAPKNativeProcess(ctx, command.Process.Pid)
	if err != nil || l.supervisor.ParentPID != l.keeper.PID || l.supervisor.Executable != l.sourceIdentity {
		return l, errors.Join(errors.New("APK keeper's actual supervisor did not execute the original signed source"), err)
	}
	if err := validateAPKRemovalProcessHandle(ctx, l.supervisorHandle, l.supervisor); err != nil {
		return l, err
	}
	operation, err := receiveAPKRemovalGuardedControl(ctx, left, l.supervisorHandle, l.supervisor, l.supervisor, l.challenge)
	if err != nil || operation != "ready" {
		return l, errors.Join(errors.New("APK keeper original supervisor did not authenticate readiness"), err)
	}
	if err := l.revalidateNativeLockPeer(ctx); err != nil {
		return l, err
	}
	if err := sendAPKRemovalGuardedControl(ctx, left, "start", l.challenge, l.supervisor); err != nil {
		return l, err
	}
	return l, nil
}

// Abort is the only supported control after launch. The original keeper keeps
// every partial OFD owner while the actual supervisor and adopted family are
// killed/reaped. A timeout preserves the owner for another bounded cleanup call.
func (l *apkRemovalKeeperSupervisorLaunch) AbortAndClose(ctx context.Context) error {
	err := l.AbortAndRetain(ctx)
	if l == nil || l.state == nil {
		return err
	}
	l.state.mu.Lock()
	reaped := l.state.owner == l && l.state.childrenReaped
	l.state.mu.Unlock()
	if !reaped {
		return err
	}
	return errors.Join(err, l.CloseAfterReaping(ctx))
}

// AbortAndRetain performs original abort and reaping only. The keeper's real
// native OFD remains retained for independent observation or subsequent phase
// custody until CloseAfterReaping is called on this same original owner.
func (l *apkRemovalKeeperSupervisorLaunch) AbortAndRetain(ctx context.Context) (result error) {
	if l == nil {
		return nil
	}
	if l.state == nil || ctx == nil {
		return errors.New("APK keeper cleanup lacks original launched ownership")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK keeper cleanup requires a fresh finite deadline")
	}
	l.state.mu.Lock()
	if l.state.owner != l || l.source == nil || l.source.launch != l {
		l.state.mu.Unlock()
		return errors.New("APK keeper launch copy cannot close original custody")
	}
	if l.state.closed {
		result = l.state.closeErr
		l.state.mu.Unlock()
		return result
	}
	if !l.state.threadLocked || l.state.ownerTID != unix.Gettid() {
		l.state.mu.Unlock()
		return errors.New("APK keeper cleanup requires its original child-creating thread")
	}
	if l.state.childrenReaped {
		result = l.state.reapErr
		l.state.mu.Unlock()
		return result
	}
	first := !l.state.abortAttempted
	l.state.abortAttempted, l.state.failed = true, true
	process := l.state.process
	l.state.mu.Unlock()
	if process != nil {
		if first && l.supervisor.PID > 1 && l.supervisorHandle != nil {
			operation, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
			err := sendAPKRemovalGuardedControl(operation, l.socket, "abort", l.challenge, l.supervisor)
			cancel()
			if err != nil {
				result = errors.Join(result, err)
				_ = unix.PidfdSendSignal(int(l.supervisorHandle.Fd()), unix.SIGKILL, nil, 0)
			}
		} else if first {
			// The genuine exec.Cmd still owns this original child when early
			// identity/pidfd acquisition failed. No numeric process is adopted.
			result = errors.Join(result, process.Kill())
		}
		grace := time.NewTimer(4 * time.Second)
		tick := time.NewTicker(5 * time.Millisecond)
		supervisorDone := false
		var adoptionErr error
		for !supervisorDone {
			select {
			case <-l.done:
				supervisorDone = true
			case <-tick.C:
				if adoptionErr == nil && l.supervisorHandle != nil && l.supervisor.PID > 1 {
					if _, err := drainAPKRemovalKeeperAdopted(ctx, l.supervisor.PID, l.supervisorHandle); err != nil {
						adoptionErr = err
						result = errors.Join(result, err)
					}
				}
			case <-grace.C:
				if l.supervisorHandle != nil {
					result = errors.Join(result, unix.PidfdSendSignal(int(l.supervisorHandle.Fd()), unix.SIGKILL, nil, 0))
				} else {
					result = errors.Join(result, process.Kill())
				}
			case <-ctx.Done():
				grace.Stop()
				tick.Stop()
				return errors.Join(result, errors.New("APK keeper retains original supervisor cleanup debt"), ctx.Err())
			}
		}
		grace.Stop()
		tick.Stop()
		result = errors.Join(result, l.waitErr)
		// This disposable subreaper has no other child-producing goroutine.
		// The genuine command wait completed first, so these remaining waits
		// account only for its actual contained, adopted original descendants.
		for {
			if err := ctx.Err(); err != nil {
				return errors.Join(result, errors.New("APK keeper retains adopted-family cleanup debt"), err)
			}
			var status unix.WaitStatus
			pid, err := unix.Wait4(-1, &status, unix.WNOHANG, nil)
			if errors.Is(err, unix.ECHILD) {
				break
			}
			if err != nil && !errors.Is(err, unix.EINTR) {
				return errors.Join(result, err)
			}
			if pid == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}
	l.state.mu.Lock()
	l.state.childrenReaped = true
	l.state.reapErr = result
	l.state.mu.Unlock()
	return result
}

func (l *apkRemovalKeeperSupervisorLaunch) CloseAfterReaping(ctx context.Context) (result error) {
	if l == nil {
		return nil
	}
	if l.state == nil || ctx == nil {
		return errors.New("APK keeper closure lacks original retained ownership")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK keeper closure requires a finite deadline")
	}
	l.state.mu.Lock()
	if l.state.owner != l || l.source == nil || l.source.launch != l {
		l.state.mu.Unlock()
		return errors.New("APK copied keeper launch cannot close original custody")
	}
	if l.state.closed {
		result = l.state.closeErr
		l.state.mu.Unlock()
		return result
	}
	if !l.state.childrenReaped || !l.state.threadLocked || l.state.ownerTID != unix.Gettid() {
		l.state.mu.Unlock()
		return errors.New("APK keeper closure requires actual original reaping and creator thread")
	}
	partial, releaseReady := l.state.nativeLockOwner, l.state.releaseReady
	result = l.state.reapErr
	l.state.mu.Unlock()
	if releaseReady {
		return l.finishSourceClosure(ctx)
	}
	if partial != nil {
		result = errors.Join(result, partial.CloseAfterReaping(ctx))
		if !partial.closed {
			return errors.Join(result, errors.New("APK keeper retains an original partial OFD owner"))
		}
	}
	if l.supervisorHandle != nil {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, l.supervisorHandle)
		if err != nil || !reaped {
			return errors.Join(result, errors.New("APK keeper lacks original supervisor reaping"), err)
		}
		result = errors.Join(result, l.supervisorHandle.Close())
	}
	if l.socket != nil {
		result = errors.Join(result, l.socket.Close())
	}
	l.state.mu.Lock()
	l.state.releaseReady = true
	l.state.releaseErr = result
	l.state.mu.Unlock()
	return l.finishSourceClosure(ctx)
}

func (l *apkRemovalKeeperSupervisorLaunch) finishSourceClosure(ctx context.Context) error {
	// The original caller thread remains retained across a deadline failure.
	// Only complete original-family reaping and descriptor release permit this
	// final source closure. A later fresh cleanup call can retry it.
	l.state.mu.Lock()
	if l.state.owner != l || !l.state.childrenReaped || !l.state.releaseReady || l.state.closed || !l.state.threadLocked || l.state.ownerTID != unix.Gettid() {
		l.state.mu.Unlock()
		return errors.New("APK keeper final source closure lacks original completed lifetime")
	}
	result := l.state.releaseErr
	l.state.mu.Unlock()
	if err := l.source.CloseAfterReaping(ctx); err != nil {
		result = errors.Join(result, err)
		l.source.state.mu.Lock()
		closed := l.source.state.closed
		l.source.state.mu.Unlock()
		if !closed {
			return result
		}
	}
	l.state.mu.Lock()
	l.state.closed = true
	l.state.threadLocked = false
	l.state.closeErr = result
	l.state.mu.Unlock()
	runtime.UnlockOSThread()
	return result
}
