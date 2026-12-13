//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
	"syscall"

	"syswarden-cli/config"
)

// This reference exists only on the actual outside launch after authenticated
// receipt. It has no manager, mutation, hook or execution-exclusion method.
// Original operationMu serializes all reads/closure with outside abort cleanup.
type apkRemovalConfigurationReference struct {
	owner                                                     *apkRemovalConfigurationReference
	launch                                                    *apkRemovalOutsideKeeperLaunch
	file                                                      *os.File
	observation                                               *config.ActivationAbsenceObservation
	responsePending                                           *apkRemovalDispatchReceived
	packet                                                    apkRemovalConfigurationPacket
	requestDelivered, responseReceived, ready, failed, closed bool
	closeErr                                                  error
}

func (l *apkRemovalOutsideKeeperLaunch) RetainConfigurationReference(ctx context.Context) (result error) {
	if l == nil || l.state == nil || ctx == nil {
		return errors.New("APK configuration receive requires original outside launch")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK configuration receive requires a finite deadline")
	}
	l.state.operationMu.Lock()
	defer l.state.operationMu.Unlock()
	l.state.mu.Lock()
	if l.state.owner != l || l.state.configuration != nil || !l.state.held || l.state.closedReceipt || l.state.releaseReady || l.state.closed || l.source == nil || l.source.keeperLaunch != l || l.outside.PID != os.Getpid() {
		l.state.mu.Unlock()
		return errors.New("APK configuration receive is original-owner and one-shot only")
	}
	r := &apkRemovalConfigurationReference{launch: l}
	r.owner = r
	l.state.configuration = r
	l.state.mu.Unlock()
	defer func() {
		if result != nil {
			r.failed = true
		}
	}()
	if err := l.source.check(ctx); err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, l.handle, l.keeper); err != nil {
		return err
	}
	request := apkRemovalConfigurationPacket{Schema: apkRemovalConfigurationSchema, Operation: "request", Challenge: l.challenge, BootID: l.source.boot, Outside: l.outside, Keeper: l.keeper}
	if err := validateAPKRemovalConfigurationPacket(request, "request", l.outside, l.keeper, l.challenge, l.source.boot); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(request)
	if err != nil {
		return err
	}
	r.requestDelivered, err = sendAPKRemovalDispatchPacketOutcome(ctx, l.socket, raw, nil)
	if err != nil {
		return err
	}
	if err := r.receiveResponse(ctx, l); err != nil {
		return err
	}
	r.ready = true
	return r.revalidate(ctx, l)
}

func (r *apkRemovalConfigurationReference) original(l *apkRemovalOutsideKeeperLaunch) bool {
	if r == nil || r.owner != r || l == nil || l.state == nil || r.launch != l {
		return false
	}
	l.state.mu.Lock()
	defer l.state.mu.Unlock()
	return l.state.owner == l && l.state.configuration == r && l.source != nil && l.source.keeperLaunch == l
}

// The outside abort loop must drain this exact pending response before reading
// the old closed control. A valid closure is preserved rather than discarded
// merely because it contains zero FDs. Caller holds original operationMu.
func (r *apkRemovalConfigurationReference) receiveResponse(ctx context.Context, l *apkRemovalOutsideKeeperLaunch) (result error) {
	if !r.original(l) || r.closed || !r.requestDelivered || r.responseReceived || r.responsePending != nil {
		return errors.New("APK configuration response is not an outstanding original receive")
	}
	received, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(ctx, l.socket, l.keeper, l.handle, []int{0, 1})
	// Consumption and semantic settlement are distinct. The original cleanup
	// must not receive again, or discard a valid closed packet on late expiry.
	r.responseReceived = consumed
	defer func() {
		if result != nil {
			r.failed = true
		}
	}()
	if received != nil {
		r.responsePending = received
		if len(received.files) == 1 {
			r.file = received.files[0]
			received.files = nil
		}
	}
	if err != nil {
		return err
	}
	return r.settleResponse(ctx, l)
}

// Caller holds original operationMu. A consumed admitted packet is processed
// from retained memory after fresh live-peer validation, never read twice.
func (r *apkRemovalConfigurationReference) drainResponse(ctx context.Context, l *apkRemovalOutsideKeeperLaunch) error {
	if !r.original(l) || r.closed || !r.requestDelivered {
		return errors.New("APK configuration response drain lost original ownership")
	}
	if !r.responseReceived {
		return r.receiveResponse(ctx, l)
	}
	if r.responsePending != nil {
		return r.settleResponse(ctx, l)
	}
	return nil
}

func (r *apkRemovalConfigurationReference) settleResponse(ctx context.Context, l *apkRemovalOutsideKeeperLaunch) (result error) {
	if !r.original(l) || r.closed || !r.responseReceived || r.responsePending == nil {
		return errors.New("APK configuration settlement lacks its original consumed packet")
	}
	defer func() {
		if result != nil {
			r.failed = true
		}
	}()
	if err := l.source.check(ctx); err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, l.handle, l.keeper); err != nil {
		return err
	}
	received := r.responsePending
	settled := false
	defer func() {
		if settled {
			r.responsePending = nil
			result = errors.Join(result, received.Close())
		}
	}()
	if r.file == nil {
		var closed apkRemovalKeeperEntryControl
		if err := decodeAPKTransitionJSON(received.raw, &closed); err != nil {
			settled = true
			return err
		}
		raw, err := apkExecutionJSON(closed)
		if err != nil || !bytes.Equal(raw, received.raw) || closed.Operation != "closed" {
			settled = true
			return errors.New("APK configuration zero-descriptor response is not original closure")
		}
		if err := validateAPKRemovalKeeperEntryControl(closed, l.outside, l.keeper, l.challenge); err != nil {
			settled = true
			return err
		}
		// A late context or peer failure keeps the authentic raw closure for
		// a fresh cleanup attempt. No stale receipt can grant closure.
		if err := validateAPKRemovalProcessHandle(ctx, l.handle, l.keeper); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		l.state.mu.Lock()
		l.state.closedReceipt = true
		l.state.refused = closed.Status != "aborted"
		l.state.mu.Unlock()
		settled = true
		return errors.New("APK original keeper closed before configuration reference")
	}
	// The actual received file remains owned even if offer interpretation or
	// observation fails. Cleanup needs no authority from this offer to abort.
	settled = true
	if err := decodeAPKTransitionJSON(received.raw, &r.packet); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(r.packet)
	if err != nil || !bytes.Equal(raw, received.raw) {
		return errors.New("APK configuration reference response is not canonical")
	}
	if err := validateAPKRemovalConfigurationPacket(r.packet, "reference", l.outside, l.keeper, l.challenge, l.source.boot); err != nil {
		return err
	}
	if err := r.checkReference(ctx, l); err != nil {
		return err
	}
	policy, err := config.CaptureActivationPolicy(ctx, "/etc/syswarden/config")
	if err != nil {
		return err
	}
	r.observation, err = policy.ObserveActivationAbsent(ctx)
	if err != nil {
		return err
	}
	if r.observation.SHA256() != r.packet.AbsenceSHA256 {
		return errors.New("APK configuration receiver observation differs from original held policy and absence")
	}
	return errors.Join(r.observation.Revalidate(ctx), r.checkReference(ctx, l))
}

func (r *apkRemovalConfigurationReference) checkReference(ctx context.Context, l *apkRemovalOutsideKeeperLaunch) error {
	if !r.original(l) || r.closed || r.file == nil {
		return errors.New("APK configuration reference lost original received custody")
	}
	if err := l.source.check(ctx); err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, l.handle, l.keeper); err != nil {
		return err
	}
	mount, err := observeAPKRemovalConfigurationReference(ctx, r.file, r.packet.Directory, l.keeper.PID)
	if err != nil || mount != r.packet.MountID {
		return errors.Join(errors.New("APK configuration reference original kernel mount or flock differs"), err)
	}
	// Path metadata is comparison evidence only. No path is opened as a lease,
	// and no flock operation can turn another description into an admitted one.
	named, err := os.Lstat("/etc/syswarden/config")
	if err != nil {
		return err
	}
	st, ok := named.Sys().(*syscall.Stat_t)
	if !ok || apkTransitionStat(st) != r.packet.Directory {
		return errors.New("APK configuration retained directory differs from its fixed original name")
	}
	return ctx.Err()
}

// Caller holds original outside operationMu. This cannot upgrade the reference
// into the old outside manager's independently owned ActivationAbsence.
func (r *apkRemovalConfigurationReference) revalidate(ctx context.Context, l *apkRemovalOutsideKeeperLaunch) error {
	if !r.original(l) || !r.ready || r.failed || r.closed || r.observation == nil {
		return errors.New("APK configuration reference is not usable original receipt custody")
	}
	if err := r.checkReference(ctx, l); err != nil {
		r.failed = true
		return err
	}
	if err := r.observation.Revalidate(ctx); err != nil {
		r.failed = true
		return err
	}
	if r.observation.SHA256() != r.packet.AbsenceSHA256 {
		r.failed = true
		return errors.New("APK configuration original observation changed")
	}
	if err := r.checkReference(ctx, l); err != nil {
		r.failed = true
		return err
	}
	return nil
}

// Caller holds outside operationMu and calls before closing original keeper
// pidfd/source. This closes only references. It never issues LOCK_UN.
func (r *apkRemovalConfigurationReference) closeAfterKeeperReaping(ctx context.Context, l *apkRemovalOutsideKeeperLaunch) error {
	if r == nil {
		return nil
	}
	if !r.original(l) {
		return errors.New("copied APK configuration receipt cannot close original reference")
	}
	if r.closed {
		return r.closeErr
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("APK configuration closure requires a fresh cleanup context")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK configuration closure requires a finite deadline")
	}
	l.state.mu.Lock()
	closedReceipt := l.state.closedReceipt
	l.state.mu.Unlock()
	reaped, err := apkRemovalOriginalProcessReaped(ctx, l.handle)
	if err != nil || !reaped || !closedReceipt {
		return errors.Join(errors.New("APK configuration reference closure precedes original keeper reaping"), err)
	}
	r.closed = true
	if r.responsePending != nil {
		r.closeErr = errors.Join(r.closeErr, r.responsePending.Close())
		r.responsePending = nil
	}
	if r.observation != nil {
		r.closeErr = errors.Join(r.closeErr, r.observation.Close())
	}
	if r.file != nil {
		r.closeErr = errors.Join(r.closeErr, r.file.Close())
	}
	return r.closeErr
}
