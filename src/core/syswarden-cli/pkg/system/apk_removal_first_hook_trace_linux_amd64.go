//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// This phase is issued only by the original locked tracer while consuming its
// real flock-exit stop. It is never reconstructed from a packet or process ID.
// The original keeper continues to own the same native lock description.
type apkRemovalFirstHookTrace struct {
	owner    *apkRemovalFirstHookTrace
	stop     *apkRemovalFamilyLockStop
	plan     *apkRemovalBarrierPlan
	child    int
	helper   apkNativeProcess
	advanced bool
}

type apkRemovalFirstHookTraceRequest struct {
	original *apkRemovalFamilyLockStop
	phase    *apkRemovalFirstHookTrace
	plan     *apkRemovalBarrierPlan
	reply    chan apkRemovalFirstHookTraceReply
}

type apkRemovalFirstHookTraceReply struct {
	phase  *apkRemovalFirstHookTrace
	helper apkNativeProcess
	err    error
}

func (c *apkRemovalFamilyController) firstHookPhase(ctx context.Context, stop *apkRemovalFamilyLockStop, phase *apkRemovalFirstHookTrace, plan *apkRemovalBarrierPlan) (*apkRemovalFirstHookTrace, apkNativeProcess, error) {
	if c == nil || ctx == nil || c.firstHookRequests == nil || stop == nil || stop.family != c {
		return nil, apkNativeProcess{}, errors.New("APK first-hook transition lacks its original tracer and stop")
	}
	request := apkRemovalFirstHookTraceRequest{original: stop, phase: phase, plan: plan, reply: make(chan apkRemovalFirstHookTraceReply, 1)}
	select {
	case c.firstHookRequests <- request:
	case <-ctx.Done():
		return nil, apkNativeProcess{}, ctx.Err()
	case <-c.done:
		return nil, apkNativeProcess{}, errors.Join(errors.New("APK first-hook family already ended"), c.final.Err)
	}
	// Once the tracer takes a request it owns the bounded result, even if the
	// caller is canceled. Losing that reply cannot reconstruct a consumed stop.
	select {
	case reply := <-request.reply:
		return reply.phase, reply.helper, errors.Join(reply.err, ctx.Err())
	case <-c.done:
		return nil, apkNativeProcess{}, errors.Join(errors.New("APK first-hook family ended during phase transfer"), c.final.Err)
	}
}

func (b *apkRemovalFamilyLockBoundary) serveFirstHook(ctx context.Context, record apkRemovalFamilyRecord, tasks map[int]*apkRemovalFamilyTask, handles map[int]int, request apkRemovalFirstHookTraceRequest) apkRemovalFirstHookTraceReply {
	fail := func(err error) apkRemovalFirstHookTraceReply {
		if b == nil {
			return apkRemovalFirstHookTraceReply{err: err}
		}
		return apkRemovalFirstHookTraceReply{phase: b.firstHook, err: err}
	}
	stop := request.original
	if b == nil || b.owner != b || stop == nil || stop.boundary != b || stop.family != b.family || stop.state == nil || stop.state.owner != stop || stop.state.closed || stop.state.failed || stop.native.PID != record.Root {
		return fail(errors.New("APK first-hook phase differs from original stop ownership"))
	}
	if request.phase == nil {
		if b.firstHook != nil || stop.state.advanced.Load() || request.plan == nil || request.plan.Supervisor != stop.supervisor || request.plan.Native != stop.native || request.plan.Helper.Identity.Inode == 0 || request.plan.Helper != stop.supervisor.Executable {
			return fail(errors.New("APK first-hook advancement is original-source and one-shot only"))
		}
		if err := b.checkStopped(ctx, record, tasks, handles); err != nil {
			return fail(err)
		}
		if _, err := b.serveStop(ctx, record, tasks, handles, apkRemovalFamilyLockStopRequest{Original: stop}); err != nil {
			return fail(err)
		}
		p := &apkRemovalFirstHookTrace{stop: stop, plan: request.plan}
		p.owner = p
		b.firstHook = p
		// Consume the old stopped authority before the only resume. Any failed
		// syscall or lost response leaves this generation unusable, never reset.
		stop.state.advanced.Store(true)
		b.held, b.armed = false, false
		if err := apkRemovalFamilyPtrace(unix.PTRACE_CONT, record.Root, 0); err != nil {
			return fail(err)
		}
		tasks[record.Root].Stopped = false
		p.advanced = true
		return apkRemovalFirstHookTraceReply{phase: p}
	}
	p := b.firstHook
	if p == nil || p.owner != p || request.phase != p || p.stop != stop || !p.advanced || !stop.state.advanced.Load() || b.held || b.armed {
		return fail(errors.New("APK first-hook observation cannot adopt another phase"))
	}
	if err := validateAPKRemovalProcessHandle(ctx, stop.handle, stop.native); err != nil {
		return fail(err)
	}
	native, err := observeAPKNativeProcess(ctx, stop.native.PID)
	if err != nil || native != stop.native {
		return fail(errors.Join(errors.New("APK first-hook original native changed"), err))
	}
	if err := b.checkNativeRepositories(ctx, int(stop.handle.Fd())); err != nil {
		return fail(err)
	}
	identity, mount, raw, err := b.nativeDescriptor(stop.descriptor)
	if err != nil || identity != stop.lock.Lock || mount != stop.mountID {
		return fail(errors.Join(errors.New("APK first-hook original lock descriptor changed"), err))
	}
	if _, err := parseAPKRemovalDescriptorFlock([]byte(raw), stop.native.PID, identity.Inode, mount); err != nil {
		return fail(err)
	}
	if p.helper.PID != 0 {
		current, err := observeAPKNativeProcess(ctx, p.helper.PID)
		if err != nil || current != p.helper || p.helper.ParentPID != stop.native.PID {
			return fail(errors.Join(errors.New("APK first-hook original helper changed"), err))
		}
		if group, ok := handles[p.helper.PID]; !ok || record.OriginalGroupStarts[p.helper.PID] != p.helper.Start || group < 0 {
			return fail(errors.New("APK first-hook helper lost original traced handle"))
		}
	}
	return apkRemovalFirstHookTraceReply{phase: p, helper: p.helper}
}

// Called by the locked tracer before any newly execed helper instruction runs.
// A shebang directly selects the retained signed CLI, so no shell is admitted.
func (p *apkRemovalFirstHookTrace) acceptExec(ctx context.Context, tid, handle int, value apkRemovalFamilyStatus) error {
	if p == nil || p.owner != p || !p.advanced || p.plan == nil || p.child != tid || p.helper.PID != 0 || value.TGID != tid || value.Parent != p.stop.native.PID {
		return errors.New("APK first-hook exec is not the one original native child")
	}
	file, err := os.Open(fmt.Sprintf("/proc/%d/exe", tid))
	if err != nil {
		return err
	}
	err = errors.Join(attestAPKRemovalChildExecutable(file, p.plan.Helper), file.Close(), ctx.Err())
	if err != nil {
		return errors.Join(errors.New("APK first-hook exec differs from original signed helper image"), err)
	}
	proc, err := openAPKRemovalFamilyProc()
	if err != nil {
		return err
	}
	args, readErr := readBoundedFirewallRemovalProcFile(proc, strconv.Itoa(tid)+"/cmdline", 4096)
	closeErr := proc.Close()
	expected := []string{fmt.Sprintf("/proc/%d/fd/3", p.stop.supervisor.PID), "internal-apk-removal-first-hook", apkRemovalFirstHookGateArgument, "pre-commit"}
	if readErr != nil || closeErr != nil || !bytes.Equal(args, []byte(strings.Join(expected, "\x00")+"\x00")) {
		return errors.Join(errors.New("APK first-hook exec arguments differ from the exact original interpreter entry"), readErr, closeErr)
	}
	if err := checkAPKRemovalFirstHookGate(ctx, tid, p.stop.supervisor.PID, p.plan); err != nil {
		return err
	}
	if err := checkAPKRemovalHelperInheritedRepositories(ctx, tid, handle, p.stop.repositories); err != nil {
		return err
	}
	p.helper = apkNativeProcess{PID: tid, ParentPID: value.Parent, Start: value.Start, Executable: p.plan.Helper}
	return nil
}

func (p *apkRemovalFirstHookTrace) acceptBirth(parent int, child int, value apkRemovalFamilyStatus) error {
	if p == nil || p.owner != p || !p.advanced || child <= 1 {
		return errors.New("APK first-hook child lacks original advancement")
	}
	if parent == p.stop.native.PID && p.child == 0 && value.TGID == child && value.Parent == parent {
		p.child = child
		return nil
	}
	if p.helper.PID != 0 && value.TGID == p.helper.PID {
		return nil
	}
	return errors.New("APK first-hook refuses an unexpected child before resume")
}

func (p *apkRemovalFirstHookTrace) guardExit(tid int, value apkRemovalFamilyStatus) error {
	if p == nil {
		return nil
	}
	if p.owner != p || tid == p.stop.native.PID || tid == p.child || value.TGID != p.helper.PID {
		return errors.New("APK first-hook original process exited before controlled family abort")
	}
	return nil
}
