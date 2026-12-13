//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
)

const apkRemovalSupervisorPacketSchema = "syswarden-apk-removal-supervisor-control/v1"

type apkRemovalSupervisorPacket struct {
	Schema          string                     `json:"schema"`
	Operation       string                     `json:"operation"`
	Challenge       string                     `json:"challenge"`
	PlanSHA256      string                     `json:"plan_sha256"`
	WitnessRequest  *apkRemovalWitnessRequest  `json:"witness_request,omitempty"`
	WitnessResponse *apkRemovalWitnessResponse `json:"witness_response,omitempty"`
}

// This owner is created from the real keeper handoff and a fresh reply from the
// original supervisor. Its shared state prevents shallow copies from replaying
// a witness sequence or obtaining a second commit proof. It owns no native OFD
// and does not independently authorize a hook acknowledgment.
type apkRemovalSupervisorReturn struct {
	socket                                      *os.File
	supervisorHandle, keeperHandle              *os.File
	nativeHandle, helperHandle                  *os.File
	outside, supervisor, keeper, native, helper apkNativeProcess
	plan                                        apkRemovalBarrierPlan
	shared                                      *apkRemovalSupervisorReturnState
}

type apkRemovalSupervisorReturnState struct {
	mu                     sync.Mutex
	owner                  *apkRemovalSupervisorReturn
	failed, closed         bool
	commitAttempted        bool
	managerIntentAttempted bool
	sequence               uint64
	tail                   string
	transaction            string
	commit                 *apkRemovalSupervisorCommitProof
	familyClosed           bool
	closeRequested         bool
}

// This capability is never serialized. A matching response document, receipt
// digest or reopened witness directory cannot recreate it. There is deliberately
// no method that consumes it to release the native hook in this increment.
type apkRemovalSupervisorCommitProof struct {
	owner    *apkRemovalSupervisorReturnState
	response apkRemovalWitnessResponse
}

func (r *apkRemovalSupervisorReturn) checkRoles(ctx context.Context, terminal bool) error {
	if r == nil || r.shared == nil || r.shared.owner != r || r.shared.closed || ctx == nil || r.socket == nil || r.outside.PID != os.Getpid() || r.keeper.ParentPID != r.outside.PID || r.supervisor.ParentPID != r.keeper.PID || r.native.ParentPID != r.supervisor.PID || r.helper.ParentPID != r.native.PID || r.plan.Supervisor != r.supervisor || r.plan.Native != r.native || r.plan.Helper != r.helper.Executable {
		return errors.New("APK supervisor return original topology is unavailable")
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != r.outside {
		return errors.Join(errors.New("APK supervisor return outside process changed"), err)
	}
	boot, err := observeAPKRemovalKeeperBoot()
	if err != nil || boot != r.plan.Original.BootID {
		return errors.Join(errors.New("APK supervisor return original boot changed"), err)
	}
	for _, role := range []struct {
		process apkNativeProcess
		handle  *os.File
	}{{r.keeper, r.keeperHandle}, {r.supervisor, r.supervisorHandle}} {
		if err := validateAPKRemovalProcessHandle(ctx, role.handle, role.process); err != nil {
			return err
		}
	}
	for _, role := range []struct {
		process apkNativeProcess
		handle  *os.File
	}{{r.native, r.nativeHandle}, {r.helper, r.helperHandle}} {
		if terminal {
			reaped, err := apkRemovalOriginalProcessReaped(ctx, role.handle)
			if err != nil || !reaped {
				return errors.Join(errors.New("APK supervisor terminal return precedes original-role reaping"), err)
			}
		} else if err := validateAPKRemovalProcessHandle(ctx, role.handle, role.process); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (r *apkRemovalSupervisorReturn) exchangeWitness(ctx context.Context, request apkRemovalWitnessRequest) (_ apkRemovalWitnessResponse, result error) {
	var empty apkRemovalWitnessResponse
	if r == nil || r.shared == nil {
		return empty, errors.New("APK witness request lacks the original supervisor return")
	}
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	defer func() {
		if result != nil {
			r.shared.failed = true
		}
	}()
	terminal := request.Operation == "terminal"
	if r.shared.owner != r || r.shared.closed || r.shared.failed && !terminal || request.Schema != apkRemovalWitnessRequestSchema || request.Challenge != "" || request.Sequence != 0 || request.PreviousSHA256 != "" {
		return empty, errors.New("APK witness request cannot supply or replay live sequence authority")
	}
	if request.Operation != "intent" && request.Operation != "commit" && request.Operation != "progress" && !terminal || r.shared.sequence == ^uint64(0) {
		return empty, errors.New("APK witness operation or sequence is outside the bounded protocol")
	}
	if request.Operation == "intent" && r.shared.sequence != 0 || request.Operation == "commit" && r.shared.sequence != 1 || request.Operation == "progress" && r.shared.commit == nil || terminal && r.shared.sequence == 0 {
		return empty, errors.New("APK witness operation is out of its original phase order")
	}
	if request.Operation == "intent" && !r.shared.managerIntentAttempted {
		return empty, errors.New("APK witness intent lacks the original retained manager source claim")
	}
	if request.Operation == "commit" {
		if r.shared.commitAttempted {
			return empty, errors.New("APK witness commit request is one-shot")
		}
		r.shared.commitAttempted = true
	}
	if err := r.checkRoles(ctx, terminal); err != nil {
		return empty, err
	}
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return empty, err
	}
	request.Challenge, request.Sequence, request.PreviousSHA256 = challenge, r.shared.sequence+1, r.shared.tail
	digest, err := apkRemovalBarrierPlanDigest(r.plan)
	if err != nil {
		return empty, err
	}
	packet := apkRemovalSupervisorPacket{Schema: apkRemovalSupervisorPacketSchema, Operation: "witness", Challenge: challenge, PlanSHA256: digest, WitnessRequest: &request}
	raw, err := apkExecutionJSON(packet)
	if err != nil {
		return empty, err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, r.socket, raw, nil); err != nil {
		return empty, err
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, r.socket, r.supervisor, r.supervisorHandle, 0)
	if err != nil {
		return empty, err
	}
	defer received.Close()
	var reply apkRemovalSupervisorPacket
	if err := decodeAPKTransitionJSON(received.raw, &reply); err != nil {
		return empty, err
	}
	if reply.Schema != packet.Schema || reply.Operation != "witness-reply" || reply.Challenge != challenge || reply.PlanSHA256 != digest || reply.WitnessRequest != nil || reply.WitnessResponse == nil {
		return empty, errors.New("APK witness reply differs from the original return channel request")
	}
	response := *reply.WitnessResponse
	if response.Schema != apkRemovalWitnessResponseSchema || response.Operation != request.Operation || response.Challenge != challenge || response.Sequence != request.Sequence || response.PreviousSHA256 != request.PreviousSHA256 || !validSHA256(response.ReceiptSHA256) || !validSHA256(response.HeadSHA256) || !strings.HasPrefix(response.Transaction, "attempt-") || !validSHA256(strings.TrimPrefix(response.Transaction, "attempt-")) || r.shared.transaction != "" && response.Transaction != r.shared.transaction || response.Committed != (request.Operation == "commit") {
		return empty, errors.New("APK witness reply changed its original sequence or durable binding")
	}
	if err := r.checkRoles(ctx, terminal); err != nil {
		return empty, err
	}
	r.shared.sequence, r.shared.tail, r.shared.transaction = response.Sequence, response.ReceiptSHA256, response.Transaction
	if response.Committed {
		r.shared.commit = &apkRemovalSupervisorCommitProof{owner: r.shared, response: response}
	}
	return response, nil
}

func (r *apkRemovalSupervisorReturn) checkControlPeer(ctx context.Context) error {
	if r == nil || r.shared == nil || r.shared.owner != r || r.shared.closed || r.socket == nil || ctx == nil {
		return errors.New("APK supervisor control lacks its original return owner")
	}
	current, err := observeAPKNativeProcess(ctx, os.Getpid())
	if err != nil || current != r.outside || r.keeper.ParentPID != current.PID || r.supervisor.ParentPID != r.keeper.PID {
		return errors.Join(errors.New("APK supervisor control original outside topology changed"), err)
	}
	for _, role := range []struct {
		process apkNativeProcess
		handle  *os.File
	}{{r.keeper, r.keeperHandle}, {r.supervisor, r.supervisorHandle}} {
		if err := validateAPKRemovalProcessHandle(ctx, role.handle, role.process); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Abort permanently disables live authority. The original supervisor must
// close its real controller before replying; this owner separately requires
// the original native/helper pidfds to prove reaping before accepting closure.
func (r *apkRemovalSupervisorReturn) AbortFamily(ctx context.Context) (result error) {
	if r == nil || r.shared == nil {
		return errors.New("APK family abort lacks original supervisor custody")
	}
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	r.shared.failed = true
	if r.shared.owner != r || r.shared.closed || r.shared.closeRequested {
		return errors.New("APK family abort return custody is unavailable")
	}
	if r.shared.familyClosed {
		return r.checkRoles(ctx, true)
	}
	if err := r.checkControlPeer(ctx); err != nil {
		return err
	}
	digest, err := apkRemovalBarrierPlanDigest(r.plan)
	if err != nil {
		return err
	}
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	packet := apkRemovalSupervisorPacket{Schema: apkRemovalSupervisorPacketSchema, Operation: "abort", Challenge: challenge, PlanSHA256: digest}
	raw, err := apkExecutionJSON(packet)
	if err != nil {
		return err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, r.socket, raw, nil); err != nil {
		return err
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, r.socket, r.supervisor, r.supervisorHandle, 0)
	if err != nil {
		return err
	}
	defer received.Close()
	var reply apkRemovalSupervisorPacket
	if err := decodeAPKTransitionJSON(received.raw, &reply); err != nil {
		return err
	}
	if reply.Schema != packet.Schema || reply.Operation != "family-closed" || reply.Challenge != challenge || reply.PlanSHA256 != digest || reply.WitnessRequest != nil || reply.WitnessResponse != nil {
		return errors.New("APK family abort reply differs from the original supervisor request")
	}
	if err := r.checkRoles(ctx, true); err != nil {
		return err
	}
	r.shared.familyClosed = true
	return nil
}

func (r *apkRemovalSupervisorReturn) RequestSupervisorExit(ctx context.Context) error {
	if r == nil || r.shared == nil {
		return errors.New("APK supervisor exit lacks original return custody")
	}
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	if r.shared.owner != r || !r.shared.familyClosed || r.shared.closed || r.shared.closeRequested {
		return errors.New("APK supervisor exit requires original completed family closure")
	}
	r.shared.closeRequested = true
	if err := r.checkRoles(ctx, true); err != nil {
		return err
	}
	digest, err := apkRemovalBarrierPlanDigest(r.plan)
	if err != nil {
		return err
	}
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	raw, err := apkExecutionJSON(apkRemovalSupervisorPacket{Schema: apkRemovalSupervisorPacketSchema, Operation: "close", Challenge: challenge, PlanSHA256: digest})
	if err != nil {
		return err
	}
	return sendAPKRemovalDispatchPacket(ctx, r.socket, raw, nil)
}

func (r *apkRemovalSupervisorReturn) CloseAfterReaping(ctx context.Context) error {
	if r == nil || r.shared == nil {
		return nil
	}
	r.shared.mu.Lock()
	defer r.shared.mu.Unlock()
	if r.shared.owner != r {
		return errors.New("APK supervisor return copy cannot close original custody")
	}
	if r.shared.closed {
		return nil
	}
	if ctx == nil {
		return errors.New("APK supervisor return closure requires a fresh context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, handle := range []*os.File{r.keeperHandle, r.supervisorHandle, r.nativeHandle, r.helperHandle} {
		reaped, err := apkRemovalOriginalProcessReaped(ctx, handle)
		if err != nil || !reaped {
			return errors.Join(errors.New("APK supervisor return cannot close before original-role reaping"), err)
		}
	}
	r.shared.closed = true
	return errors.Join(r.closeHandles(), r.socket.Close())
}

func (r *apkRemovalSupervisorReturn) closeHandles() error {
	if r == nil {
		return nil
	}
	var result error
	for _, handle := range []*os.File{r.supervisorHandle, r.keeperHandle, r.nativeHandle, r.helperHandle} {
		if handle != nil {
			result = errors.Join(result, handle.Close())
		}
	}
	return result
}
