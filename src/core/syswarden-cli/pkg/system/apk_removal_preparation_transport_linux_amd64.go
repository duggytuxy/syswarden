//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"os"
)

const apkRemovalPreparationExchangeSchema = "syswarden-apk-removal-preparation-exchange/v1"

type apkRemovalPreparationExchange struct {
	Schema       string                      `json:"schema"`
	Operation    string                      `json:"operation"`
	Challenge    string                      `json:"challenge"`
	IntentSHA256 string                      `json:"intent_sha256"`
	Outside      apkNativeProcess            `json:"outside"`
	Keeper       apkNativeProcess            `json:"keeper"`
	Scope        *apkRemovalPreparationScope `json:"scope,omitempty"`
	ScopeSHA256  string                      `json:"scope_sha256,omitempty"`
	Status       string                      `json:"status,omitempty"`
}

type apkRemovalOutsidePreparation struct {
	owner                                  *apkRemovalOutsidePreparation
	launch                                 *apkRemovalOutsideKeeperLaunch
	request                                apkRemovalPreparationExchange
	response                               apkRemovalPreparationExchange
	pending                                *apkRemovalDispatchReceived
	delivered, consumed, attempted, failed bool
}

func apkRemovalPreparationRecordDigest(p apkRemovalPreparationRecord) (string, error) {
	if err := validateAPKRemovalPreparationRecord(p); err != nil {
		return "", err
	}
	raw, err := apkExecutionJSON(p)
	if err != nil {
		return "", err
	}
	return apkTransitionDigest(raw), nil
}

func (l *apkRemovalOutsideKeeperLaunch) Prepare(ctx context.Context) (result error) {
	if l == nil || l.state == nil || ctx == nil {
		return errors.New("APK preparation lacks its original outside launch")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK preparation requires a finite original operation deadline")
	}
	l.state.operationMu.Lock()
	defer l.state.operationMu.Unlock()
	if l.state.owner != l || !l.state.held || l.state.closed || l.state.closedReceipt || l.state.preparation != nil || l.source == nil || l.source.preparation == nil || l.source.keeperLaunch != l || l.outside.PID != os.Getpid() {
		return errors.New("APK outside preparation is one-shot and original-owner only")
	}
	r := &apkRemovalOutsidePreparation{launch: l, attempted: true}
	r.owner = r
	l.state.preparation = r
	defer func() {
		if result != nil {
			r.failed = true
		}
	}()
	if err := l.source.preparation.validateSource(ctx); err != nil {
		return err
	}
	if l.state.configuration == nil || !l.state.configuration.ready || l.state.configuration.failed {
		return errors.New("APK preparation lacks actual retained configuration reference")
	}
	if err := l.state.configuration.revalidate(ctx, l); err != nil {
		return err
	}
	digest, err := apkRemovalPreparationRecordDigest(l.source.preparation.record)
	if err != nil {
		return err
	}
	r.request = apkRemovalPreparationExchange{Schema: apkRemovalPreparationExchangeSchema, Operation: "prepare", Challenge: l.challenge, IntentSHA256: digest, Outside: l.outside, Keeper: l.keeper}
	raw, err := apkExecutionJSON(r.request)
	if err != nil {
		return err
	}
	r.delivered, err = sendAPKRemovalDispatchPacketOutcome(ctx, l.socket, raw, nil)
	if err != nil {
		return err
	}
	return r.drain(ctx, l)
}

// Actual queue consumption remains distinct from settlement after a trailing
// context failure. Cleanup drains only this original outstanding exchange.
func (r *apkRemovalOutsidePreparation) drain(ctx context.Context, l *apkRemovalOutsideKeeperLaunch) (result error) {
	if r == nil || r.owner != r || r.launch != l || l.state.preparation != r || !r.delivered {
		return errors.New("APK preparation drain lost original exchange ownership")
	}
	defer func() {
		if result != nil {
			r.failed = true
		}
	}()
	if !r.consumed {
		received, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(ctx, l.socket, l.keeper, l.handle, []int{0})
		r.consumed, r.pending = consumed, received
		if err != nil {
			return err
		}
	}
	if r.pending == nil {
		return nil
	}
	if err := l.source.check(ctx); err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, l.handle, l.keeper); err != nil {
		return err
	}
	p := r.pending
	settled := false
	defer func() {
		if settled {
			r.pending = nil
			result = errors.Join(result, p.Close())
		}
	}()
	var closed apkRemovalKeeperEntryControl
	if decodeAPKTransitionJSON(p.raw, &closed) == nil {
		raw, err := apkExecutionJSON(closed)
		if err != nil || !bytes.Equal(raw, p.raw) || closed.Operation != "closed" {
			settled = true
			return errors.New("APK preparation received invalid closure")
		}
		if err := validateAPKRemovalKeeperEntryControl(closed, l.outside, l.keeper, l.challenge); err != nil {
			settled = true
			return err
		}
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
		return errors.New("APK original keeper closed before preparation result")
	}
	settled = true
	var refusal apkRemovalPreparationRefusal
	if decodeAPKTransitionJSON(p.raw, &refusal) == nil && refusal.Schema == apkRemovalPreparationRefusalSchema {
		if err := validateAPKRemovalPreparationRefusal(refusal, r.request, p.raw); err != nil {
			return err
		}
		return errors.New("APK preparation refused at " + refusal.Stage + " (" + refusal.Class + "); original owners and any partial recovery debt remain explicit")
	}
	if err := decodeAPKTransitionJSON(p.raw, &r.response); err != nil {
		return err
	}
	raw, err := apkExecutionJSON(r.response)
	if err != nil || !bytes.Equal(raw, p.raw) {
		return errors.New("APK preparation result is not canonical")
	}
	response := r.response
	if response.Schema != r.request.Schema || response.Operation != "result" || response.Challenge != r.request.Challenge || response.IntentSHA256 != r.request.IntentSHA256 || response.Outside != l.outside || response.Keeper != l.keeper {
		return errors.New("APK preparation result differs from the actual original request")
	}
	if response.Status == "refused" {
		return errors.New("APK preparation refused; original owners and any partial recovery debt remain explicit")
	}
	if response.Scope == nil {
		return errors.New("APK preparation returned no exact effect scope")
	}
	_, digest, err := response.Scope.canonical()
	if err != nil || digest != response.ScopeSHA256 {
		return errors.Join(errors.New("APK preparation result scope differs"), err)
	}
	intent := l.source.preparation.record
	if intent.Operation == "assess" && response.Status != "assessed" || intent.Operation == "apply" && (response.Status != "restored" || digest != intent.Approval) {
		return errors.New("APK preparation result has an unapproved outcome")
	}
	return errors.Join(l.source.preparation.validateSource(ctx), l.state.configuration.revalidate(ctx, l))
}

func runAPKRemovalKeeperPreparation(ctx context.Context, b *apkRemovalKeeperEntryBootstrap, c *apkRemovalConsumerCustody) (bool, error) {
	if b == nil || b.owner != b || b.sourceOwner == nil || b.sourceOwner.preparation == nil || c == nil || c.source != b.sourceOwner {
		return false, errors.New("APK keeper preparation lacks original invocation and consumers")
	}
	received, err := receiveAPKRemovalDispatchPacket(ctx, b.socket, b.outside, b.outsideHandle, 0)
	if err != nil {
		return false, err
	}
	raw := bytes.Clone(received.raw)
	if err := received.Close(); err != nil {
		return false, err
	}
	var abort apkRemovalKeeperEntryControl
	if decodeAPKTransitionJSON(raw, &abort) == nil {
		canonical, err := apkExecutionJSON(abort)
		if err != nil || !bytes.Equal(canonical, raw) || abort.Operation != "abort" {
			return false, errors.New("APK preparation wait received invalid abort")
		}
		if err := validateAPKRemovalKeeperEntryControl(abort, b.outside, b.keeper, b.packet.Challenge); err != nil {
			return false, err
		}
		return true, nil
	}
	var request apkRemovalPreparationExchange
	if err := decodeAPKTransitionJSON(raw, &request); err != nil {
		return false, err
	}
	canonical, err := apkExecutionJSON(request)
	digest, digestErr := apkRemovalPreparationRecordDigest(b.sourceOwner.preparation.record)
	expected := apkRemovalPreparationExchange{Schema: apkRemovalPreparationExchangeSchema, Operation: "prepare", Challenge: b.packet.Challenge, IntentSHA256: digest, Outside: b.outside, Keeper: b.keeper}
	want, wantErr := apkExecutionJSON(expected)
	if err != nil || digestErr != nil || wantErr != nil || !bytes.Equal(canonical, raw) || !bytes.Equal(raw, want) {
		return false, errors.New("APK preparation request differs from original invocation")
	}
	intent := b.sourceOwner.preparation
	var scope apkRemovalPreparationScope
	var operationErr error
	if intent.record.Operation == "assess" {
		scope, operationErr = c.AssessAbsentImagePreparation(ctx, intent)
	} else {
		operationErr = c.ApplyAbsentImagePreparation(ctx, intent)
		if operationErr == nil {
			operationErr = c.advanceFirstHookPreparation(ctx)
		}
		if operationErr == nil {
			c.mu.Lock()
			if c.preparation == nil || c.preparation.intent != intent || !c.preparation.applied {
				operationErr = errors.New("APK apply returned without its original completed fence owner")
			} else {
				raw, encodeErr := apkExecutionJSON(c.preparation.scope)
				operationErr = encodeErr
				if encodeErr == nil {
					operationErr = decodeAPKTransitionJSON(raw, &scope)
				}
			}
			c.mu.Unlock()
		}
	}
	if intent.record.Operation == "apply" {
		// A fresh bounded cleanup context permits only explicit original-owner
		// restoration while the same native stop and supervisor remain live.
		operationErr = errors.Join(operationErr, restoreAPKRemovalPreparation(c, intent))
	}
	response := expected
	response.Operation = "result"
	response.Status = "refused"
	if operationErr == nil {
		response.Scope = &scope
		_, response.ScopeSHA256, operationErr = scope.canonical()
		if operationErr == nil {
			response.Status = "assessed"
			if intent.record.Operation == "apply" {
				response.Status = "restored"
			}
		}
	}
	if operationErr != nil {
		raw, err = apkExecutionJSON(newAPKRemovalPreparationRefusal(expected, operationErr))
	} else {
		raw, err = apkExecutionJSON(response)
	}
	if err != nil {
		return false, errors.Join(operationErr, err)
	}
	if err := sendAPKRemovalDispatchPacket(ctx, b.socket, raw, nil); err != nil {
		return false, errors.Join(operationErr, err)
	}
	control, err := receiveAPKRemovalKeeperEntryControl(ctx, b.socket, b.outsideHandle, b.outside, b.outside, b.keeper, b.packet.Challenge)
	if err != nil || control.Operation != "abort" {
		return false, errors.Join(operationErr, errors.New("APK preparation permits only original abort after its result"), err)
	}
	return true, operationErr
}
