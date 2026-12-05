//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

type apkRemovalFirstHookSupervisor struct {
	owner             *apkRemovalFirstHookSupervisor
	bootstrap         *apkRemovalGuardedSupervisorBootstrap
	stop              *apkRemovalFamilyLockStop
	binding           apkRemovalFirstHookBinding
	phase             *apkRemovalFirstHookTrace
	listener          *net.UnixListener
	connection        *net.UnixConn
	helperHandle      *os.File
	held              *apkRemovalFirstHookHeld
	consumed, ready   bool
	responseAttempted bool
}

func (b *apkRemovalGuardedSupervisorBootstrap) nativePreparationPhase(ctx context.Context, stop *apkRemovalFamilyLockStop) error {
	if b == nil || b.owner != b || stop == nil || stop.family == nil {
		return errors.New("APK preparation phase lacks original supervisor and family")
	}
	if b.firstHook == nil {
		_, err := stop.family.originalNativeLockStop(ctx, stop)
		return err
	}
	f := b.firstHook
	if f.owner != f || f.bootstrap != b || f.stop != stop || !f.consumed || f.phase == nil {
		return errors.New("APK first-hook supervisor has an ambiguous consumed phase")
	}
	phase, helper, err := stop.family.firstHookPhase(ctx, stop, f.phase, nil)
	if err != nil || phase != f.phase {
		return errors.Join(errors.New("APK first-hook original trace phase changed"), err)
	}
	if f.ready && (f.held == nil || helper != f.held.Observation.Peer.Helper) {
		return errors.New("APK first-hook held helper differs from the original tracer")
	}
	return nil
}

func (b *apkRemovalGuardedSupervisorBootstrap) advanceFirstHook(ctx context.Context, stop *apkRemovalFamilyLockStop, request apkRemovalFirstHookExchange, listener *os.File) (result error) {
	stage := "first-hook-preflight"
	defer func() { result = apkRemovalPreparationStageFailure(stage, result) }()
	if b == nil || b.owner != b || b.firstHook != nil || b.preparationStore == nil || stop == nil || b.original == nil || b.original.stop != stop || request.Schema != apkRemovalFirstHookExchangeSchema || request.Operation != "advance" || request.Held != nil || request.Refusal != nil || listener == nil {
		return errors.New("APK first-hook supervisor transition is original and one-shot only")
	}
	w := b.preparationStore
	if w.scope.Purpose != apkRemovalFirstHookPurpose || w.scope.FirstHook == nil || w.sequence != 8 || w.state.firstHookIntent == nil || w.state.firstHookHeld != nil || w.state.images != [3]string{"fenced", "fenced", "fenced"} || !reflect.DeepEqual(*w.state.firstHookIntent, request.Binding.Intent) {
		return errors.New("APK first-hook advancement lacks the exact durable original fence and intent")
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return err
	}
	if err := validateAPKRemovalFirstHookBinding(request.Binding); err != nil {
		return err
	}
	value, raw, err := readAPKRemovalFirstHookBinding(ctx)
	expected, encodeErr := apkExecutionJSON(request.Binding)
	if err != nil || encodeErr != nil || !bytes.Equal(raw, expected) || !reflect.DeepEqual(value, request.Binding) {
		return errors.Join(errors.New("APK first-hook live binding differs from original keeper request"), err, encodeErr)
	}
	plan := value.Plan
	if plan.Repositories == nil || *plan.Repositories != stop.repositories || value.Intent.Repositories == nil || *value.Intent.Repositories != stop.repositories {
		return errors.New("APK first-hook repositories differ from the original stopped descriptor")
	}
	runtimeDigest, err := apkRemovalRuntimeBindingsDigest(b.packet.Inputs)
	if err != nil || plan.Supervisor != b.supervisor || plan.Native != stop.native || plan.Helper != b.packet.Source || plan.Original != b.original.offer.Binding || plan.SnapshotSHA256 != b.original.offer.SnapshotSHA256 || !reflect.DeepEqual(plan.Lock, stop.lock) || plan.RuntimeSHA256 != runtimeDigest || plan.StartupSHA256 != b.startup.proof.InputsSHA256 || value.Intent.DeadlineBootNano != b.preparation.DeadlineBootNano || value.Intent.Keeper != b.keeper || value.Intent.ScopeSHA256 != w.scopeDigest {
		return errors.Join(errors.New("APK first-hook request differs from actual supervisor originals"), err)
	}
	if err := validateAPKRemovalFirstHookInsertion(w.scope.FirstHook.Hooks, plan.Hooks, plan.Gate); err != nil {
		return err
	}
	hooks, err := captureAPKRemovalHooks(ctx, "/", &plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &plan.Hooks) {
		return errors.Join(errors.New("APK first-hook actual published hooks changed"), err)
	}
	listenerType, err := unix.GetsockoptInt(int(listener.Fd()), unix.SOL_SOCKET, unix.SO_TYPE)
	accepting, acceptErr := unix.GetsockoptInt(int(listener.Fd()), unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	address, addressErr := unix.Getsockname(int(listener.Fd()))
	unixAddress, ok := address.(*unix.SockaddrUnix)
	if err != nil || acceptErr != nil || addressErr != nil || listenerType != unix.SOCK_SEQPACKET || accepting != 1 || !ok || unixAddress.Name != value.Intent.SocketPath {
		return errors.Join(errors.New("APK first-hook listener is not the exact original seqpacket endpoint"), err, acceptErr, addressErr)
	}
	converted, err := net.FileListener(listener)
	if err != nil {
		return err
	}
	realListener, ok := converted.(*net.UnixListener)
	if !ok {
		return errors.Join(errors.New("APK first-hook listener has wrong protocol"), converted.Close())
	}
	realListener.SetUnlinkOnClose(false)
	f := &apkRemovalFirstHookSupervisor{bootstrap: b, stop: stop, binding: value, listener: realListener}
	f.owner = f
	b.firstHook = f
	stage = "first-hook-attach"
	if err := stop.boundary.input.attachFirstHookOriginal(ctx, b.original, stop.boundary.diagnostics); err != nil {
		return err
	}
	f.consumed = true
	stage = "first-hook-advance"
	f.phase, _, err = stop.family.firstHookPhase(ctx, stop, nil, &plan)
	if err != nil {
		return err
	}
	stage = "first-hook-await-prompt"
	prompt, err := stop.boundary.input.AwaitPrompt(ctx, plan.Warnings)
	if err != nil {
		return err
	}
	stage = "first-hook-confirm"
	if err := stop.boundary.input.confirmFirstHook(ctx, f.phase, prompt); err != nil {
		return err
	}
	stage = "first-hook-accept"
	f.connection, err = f.acceptHelper(ctx)
	if err != nil {
		return err
	}
	stage = "first-hook-observe"
	observation, helperHandle, err := f.observe(ctx, apkTransitionDigest(raw))
	f.helperHandle = helperHandle
	if err != nil {
		return err
	}
	f.held = &apkRemovalFirstHookHeld{Schema: apkRemovalFirstHookHeldSchema, Binding: value, HandoffSHA256: apkTransitionDigest(raw), Observation: observation}
	f.ready = true
	stage = "first-hook-phase"
	if err := b.nativePreparationPhase(ctx, stop); err != nil {
		return err
	}
	stage = "first-hook-send"
	response := apkRemovalFirstHookExchange{Schema: apkRemovalFirstHookExchangeSchema, Operation: "held", Binding: value, Held: f.held}
	responseRaw, err := apkExecutionJSON(response)
	if err != nil {
		return err
	}
	f.responseAttempted = true
	return sendAPKRemovalDispatchPacket(ctx, b.socket, responseRaw, []*os.File{f.helperHandle})
}

// Only the original listener waits here. A trace refusal must reach the
// keeper before its outer deadline so it can reap adopted native children.
func (f *apkRemovalFirstHookSupervisor) acceptHelper(ctx context.Context) (*net.UnixConn, error) {
	deadline, ok := ctx.Deadline()
	if !ok || f.stop.family.traceLifetime == nil {
		return nil, errors.New("APK first-hook accept requires original finite deadline and trace lifetime")
	}
	if err := f.listener.SetDeadline(deadline); err != nil {
		return nil, err
	}
	interrupt := func() { _ = f.listener.SetDeadline(time.Now()) }
	stopTrace := retainNativeHookCancellation(f.stop.family.traceLifetime, interrupt)
	defer stopTrace()
	stopCaller := retainNativeHookCancellation(ctx, interrupt)
	defer stopCaller()
	conn, err := f.listener.AcceptUnix()
	cause := context.Cause(f.stop.family.traceLifetime)
	if cause == nil {
		cause = ctx.Err()
	}
	if cause != nil {
		if conn != nil {
			return nil, errors.Join(cause, conn.Close())
		}
		return nil, cause
	}
	return conn, err
}

func (f *apkRemovalFirstHookSupervisor) observe(ctx context.Context, handoff string) (apkRemovalBarrierObservation, *os.File, error) {
	var empty apkRemovalBarrierObservation
	b, plan := f.bootstrap, f.binding.Plan
	if err := f.stop.boundary.checkNativeRepositories(ctx, int(f.stop.handle.Fd())); err != nil {
		return empty, nil, err
	}
	if err := b.startup.Revalidate(ctx); err != nil {
		return empty, nil, err
	}
	peer, err := observeAPKRemovalHookPeer(ctx, f.connection, apkRemovalHookPeerBinding{PlanSHA256: f.binding.PlanSHA256, HandoffSHA256: handoff, Supervisor: plan.Supervisor, Native: plan.Native, Helper: plan.Helper})
	if err != nil {
		return empty, nil, err
	}
	phase, helper, err := f.stop.family.firstHookPhase(ctx, f.stop, f.phase, nil)
	if err != nil || phase != f.phase || helper != peer.Helper {
		return empty, nil, errors.Join(errors.New("APK first-hook actual sender was not the admitted original traced helper"), err)
	}
	state, err := observeAPKRemovalPreCommit(ctx, "/", b.original.snapshot, plan.SnapshotSHA256, plan.Original, plan.Supervisor, plan.Native, &plan.Lock)
	if err != nil {
		return empty, nil, err
	}
	output, raw, err := observeAPKRemovalGuardedOutput(ctx, f.stop.boundary.diagnostics, plan.Native, f.stop.handle, plan.Original.Selected.PackageName)
	if err != nil {
		return empty, nil, err
	}
	original, err := readAPKRemovalOriginalSnapshot(b.original.snapshot, plan.SnapshotSHA256, plan.Original)
	if err != nil {
		return empty, nil, err
	}
	summary, err := observeAPKRemovalSummary(raw, original.World, original.Database, plan.Original.Selected, plan.Warnings, "/"+plan.Gate.Path)
	if err != nil {
		return empty, nil, err
	}
	hooks, err := captureAPKRemovalHooks(ctx, "/", &plan.Gate)
	if err != nil || !reflect.DeepEqual(hooks, &plan.Hooks) {
		return empty, nil, errors.Join(errors.New("APK first-hook actual inventory changed"), err)
	}
	hooksRaw, err := apkExecutionJSON(hooks)
	if err != nil {
		return empty, nil, err
	}
	joined, err := f.stop.family.Join(ctx, plan.Native, peer.Helper)
	if err != nil {
		return empty, nil, err
	}
	defer joined.Close()
	var handle *os.File
	for _, group := range joined.Groups {
		if group.Identity.TGID == peer.Helper.PID && group.Identity.Start == peer.Helper.Start {
			handle, err = duplicateAPKRemovalProcessHandle(ctx, group.Handle, peer.Helper)
			if err != nil {
				return empty, nil, err
			}
		}
	}
	if handle == nil {
		return empty, nil, errors.New("APK first-hook original joined helper handle is absent")
	}
	finalOutput, _, err := observeAPKRemovalGuardedOutput(ctx, f.stop.boundary.diagnostics, plan.Native, f.stop.handle, plan.Original.Selected.PackageName)
	if err != nil || finalOutput != output {
		return empty, handle, errors.Join(errors.New("APK first-hook output changed during actual family join"), err)
	}
	finalState, err := observeAPKRemovalPreCommit(ctx, "/", b.original.snapshot, plan.SnapshotSHA256, plan.Original, plan.Supervisor, plan.Native, &plan.Lock)
	if err != nil || finalState != state {
		return empty, handle, errors.Join(errors.New("APK first-hook original package or lock state changed"), err)
	}
	if err := b.startup.Revalidate(ctx); err != nil {
		return empty, handle, err
	}
	if err := f.stop.boundary.checkNativeRepositories(ctx, int(f.stop.handle.Fd())); err != nil {
		return empty, handle, err
	}
	return apkRemovalBarrierObservation{Repositories: &f.stop.repositories, PlanSHA256: f.binding.PlanSHA256, Peer: peer, State: state, Output: output, Summary: summary, HooksSHA256: apkTransitionDigest(hooksRaw)}, handle, nil
}

func (f *apkRemovalFirstHookSupervisor) closeAfterReaping(ctx context.Context) error {
	if f == nil {
		return nil
	}
	if f.owner != f || f.stop == nil || f.stop.family == nil || ctx == nil {
		return errors.New("APK first-hook supervisor close lacks original family")
	}
	select {
	case <-f.stop.family.done:
	default:
		return errors.New("APK first-hook retains live helper connection until actual family reaping")
	}
	if !f.stop.family.final.Record.CleanupComplete || !f.stop.family.final.Record.OriginalGroupsReaped || !f.stop.family.final.Record.WaitChildrenExhausted {
		return errors.New("APK first-hook original family cleanup remains incomplete")
	}
	var result error
	if f.connection != nil {
		result = errors.Join(result, f.connection.Close())
		f.connection = nil
	}
	if f.listener != nil {
		result = errors.Join(result, f.listener.Close())
		f.listener = nil
	}
	if f.helperHandle != nil {
		result = errors.Join(result, f.helperHandle.Close())
		f.helperHandle = nil
	}
	return result
}

// Durable progress is checked against live original owners before publication.
// The detached request cannot create a tracer phase or a helper observation.
func (w *apkRemovalPreparationStore) validateFirstHookProgress(ctx context.Context, request apkRemovalPreparationJournalRequest) error {
	if request.Operation != "first-hook-intent" && request.Operation != "first-hook-held" {
		return nil
	}
	b := w.bootstrap
	if w.scope.Purpose != apkRemovalFirstHookPurpose || w.scope.FirstHook == nil || request.Index != -1 || request.Image != nil || request.Manager != nil || b == nil || b.preparation == nil {
		return errors.New("APK first-hook progress lacks its original approved generation")
	}
	if request.Operation == "first-hook-intent" {
		h := request.FirstHookIntent
		if h == nil || request.FirstHookHeld != nil || b.firstHook != nil || w.sequence != 7 {
			return errors.New("APK first-hook intent cannot replay or adopt advancement")
		}
		content, err := apkRemovalFirstHookGateBytes(b.supervisor.PID)
		if err != nil {
			return err
		}
		hooks, err := apkExecutionJSON(w.scope.FirstHook.Hooks)
		if err != nil {
			return err
		}
		if h.Schema != apkRemovalFirstHookIntentSchema || !validSHA256(h.Challenge) || h.ScopeSHA256 != w.scopeDigest || h.SnapshotSHA256 != b.original.offer.SnapshotSHA256 || h.Keeper != b.keeper || h.Supervisor != b.supervisor || h.Native != w.stop.native || h.Repositories == nil || *h.Repositories != w.stop.repositories || h.GatePath != w.scope.FirstHook.GatePath || !bytes.Equal(h.GateContent, content) || h.BindingPath != apkRemovalFirstHookRoot+"/binding.json" || h.SocketPath != apkRemovalFirstHookRoot+"/hook.sock" || h.HooksBeforeSHA256 != apkTransitionDigest(hooks) || h.DeadlineBootNano != b.preparation.DeadlineBootNano {
			return errors.New("APK first-hook intent differs from actual original custody")
		}
		return w.checkPeer(ctx, false)
	}
	f := b.firstHook
	if request.FirstHookIntent != nil || request.FirstHookHeld == nil || w.sequence != 8 || f == nil || f.owner != f || !f.ready || f.held == nil || !reflect.DeepEqual(*request.FirstHookHeld, *f.held) {
		return errors.New("APK first-hook held request was not produced by the actual original supervisor")
	}
	return b.nativePreparationPhase(ctx, w.stop)
}
