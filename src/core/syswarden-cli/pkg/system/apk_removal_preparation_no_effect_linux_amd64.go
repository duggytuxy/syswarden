//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
)

const apkNoEffectRequestSchema = "syswarden-apk-preparation-no-effect-request/v1"
const apkNoEffectResponseSchema = "syswarden-apk-preparation-no-effect-response/v1"
const apkNoEffectReceiptSchema = "syswarden-apk-preparation-no-effect-receipt/v1"

type apkNoEffectRequest struct {
	Schema         string                         `json:"schema"`
	Operation      string                         `json:"operation"`
	Challenge      string                         `json:"challenge"`
	Sequence       uint64                         `json:"sequence"`
	PreviousSHA256 string                         `json:"previous_sha256"`
	Images         [3]nativeActivationRuntimeFile `json:"images"`
}
type apkNoEffectReceipt struct {
	Schema             string                         `json:"schema"`
	Transaction        string                         `json:"transaction"`
	Sequence           uint64                         `json:"sequence"`
	PreviousSHA256     string                         `json:"previous_sha256"`
	ScopeSHA256        string                         `json:"scope_sha256"`
	Original           apkRemovalStoppedOriginalOffer `json:"original_snapshot"`
	Request            apkNoEffectRequest             `json:"request"`
	Outcome            string                         `json:"outcome"`
	NativeResume       bool                           `json:"native_resume"`
	PackageErase       bool                           `json:"package_erase"`
	HookAcknowledgment bool                           `json:"hook_acknowledgment"`
}
type apkNoEffectStore struct {
	owner     *apkNoEffectStore
	store     *apkRemovalPreparationStore
	request   apkNoEffectRequest
	confirmed bool
}
type apkNoEffectKeeper struct {
	owner                                      *apkNoEffectKeeper
	journal                                    *apkRemovalPreparationJournal
	preparation                                *apkRemovalExecutionPreparation
	request                                    apkNoEffectRequest
	raw                                        []byte
	delivered, consumed, settled, acknowledged bool
	response                                   *apkRemovalDispatchReceived
	failure                                    error
}

// This validation does not clear sticky failures or authorize image changes.
// Only the same concrete preparation can prove no attempted chmod and exact
// unchanged images while the original approval and stopped generation remain.
func (j *apkRemovalPreparationJournal) validateNoEffect(ctx context.Context, c *apkRemovalConsumerCustody) ([3]nativeActivationRuntimeFile, error) {
	var empty [3]nativeActivationRuntimeFile
	if j == nil || j.owner != j || j.consumers != c || c == nil || !c.original() || c.preparation == nil || !c.preparation.originalAbsent(c) || c.preparation.journal != j || c.preparation.intent != j.intent || !j.sameScope(c.preparation.scope) || j.closed || j.intent == nil || !j.intent.claimed || j.intent.consumers != c || ctx == nil {
		return empty, errors.New("APK no-effect reconciliation lost its original keeper generation")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return empty, errors.New("APK no-effect reconciliation requires finite original approval")
	}
	if err := j.intent.validate(ctx, c); err != nil {
		return empty, err
	}
	return c.preparation.journalNoEffectObservation(ctx, c)
}

func (j *apkRemovalPreparationJournal) FinishNoEffect(ctx context.Context, c *apkRemovalConsumerCustody) (result error) {
	if j == nil {
		return errors.New("APK no-effect terminal lacks its original journal")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	images, err := j.validateNoEffect(ctx, c)
	if err != nil {
		return err
	}
	if j.noEffect != nil || j.effectAttempted || j.ordinaryUnsettled || j.terminal || j.pending != nil || j.retirement != nil || j.sequence != 1 || !validSHA256(j.tail) || !validAPKRemovalPreparationTransaction(j.transaction) {
		return errors.New("APK no-effect terminal requires exactly one settled original intent")
	}
	n := &apkNoEffectKeeper{journal: j, preparation: c.preparation}
	n.owner = n
	j.noEffect = n
	defer func() {
		if result != nil {
			j.failed = true
			n.failure = errors.Join(n.failure, result)
		}
	}()
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	n.request = apkNoEffectRequest{Schema: apkNoEffectRequestSchema, Operation: "no-effect-terminal", Challenge: challenge, Sequence: 2, PreviousSHA256: j.tail, Images: images}
	n.raw, err = apkExecutionJSON(n.request)
	if err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, c.kept.supervisorHandle, c.launch.supervisor); err != nil {
		return err
	}
	n.delivered, err = sendAPKRemovalDispatchPacketOutcome(ctx, c.launch.socket, n.raw, nil)
	if err != nil {
		return err
	}
	return j.settleNoEffect(ctx, false)
}

// Called with j.mu held. Original pending packets are settled once, never
// resent. A valid late response supplies cleanup knowledge despite sticky error.
func (j *apkRemovalPreparationJournal) settleNoEffect(ctx context.Context, cleanup bool) error {
	n := j.noEffect
	if n == nil || n.settled {
		return nil
	}
	if n.owner != n || n.journal != j || j.consumers == nil || n.preparation != j.consumers.preparation {
		return errors.New("APK no-effect response lost its original packet owner")
	}
	if !n.delivered {
		n.settled = true
		return n.failure
	}
	c := j.consumers
	if !n.consumed {
		packet, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(ctx, c.launch.socket, c.launch.supervisor, c.kept.supervisorHandle, []int{0})
		n.response, n.consumed = packet, consumed
		n.failure = errors.Join(n.failure, err)
		if !consumed {
			return n.failure
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(n.failure, err)
	}
	if err := validateAPKRemovalProcessHandle(ctx, c.kept.supervisorHandle, c.launch.supervisor); err != nil {
		return errors.Join(n.failure, err)
	}
	if n.response == nil {
		n.settled = true
		return errors.Join(errors.New("APK no-effect response lacks admitted original credentials"), n.failure)
	}
	var response apkRemovalPreparationJournalResponse
	err := decodeAPKTransitionJSON(n.response.raw, &response)
	canonical, canonicalErr := apkExecutionJSON(response)
	closeErr := n.response.Close()
	n.settled = true
	if err != nil || canonicalErr != nil || closeErr != nil || !bytes.Equal(canonical, n.response.raw) || response.Schema != apkNoEffectResponseSchema || response.Operation != n.request.Operation || response.Challenge != n.request.Challenge || response.Sequence != 2 || response.PreviousSHA256 != n.request.PreviousSHA256 || response.Transaction != j.transaction || !validSHA256(response.ReceiptSHA256) || !validSHA256(response.HeadSHA256) {
		return errors.Join(errors.New("APK no-effect response differs from its original intent generation"), n.failure, err, canonicalErr, closeErr)
	}
	j.sequence, j.tail, j.terminal = response.Sequence, response.ReceiptSHA256, true
	n.acknowledged = true
	if n.failure != nil {
		return n.failure
	}
	if cleanup {
		return nil
	}
	_, err = j.validateNoEffect(ctx, c)
	return err
}

// Serialized by the original preparation operation; do not acquire j.mu here.
func (j *apkRemovalPreparationJournal) noEffectAcknowledged(c *apkRemovalConsumerCustody, p *apkRemovalExecutionPreparation) bool {
	if j == nil || j.owner != j || c == nil || !c.original() || j.consumers != c || p == nil || p.owner != p || c.preparation != p || p.journal != j || p.intent != j.intent {
		return false
	}
	n := j.noEffect
	return n != nil && n.owner == n && n.journal == j && n.preparation == p && n.settled && n.acknowledged && j.terminal && j.sequence == 2
}

func handleAPKNoEffectRequest(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop, raw []byte) ([]byte, error) {
	var request apkNoEffectRequest
	if len(raw) == 0 || len(raw) > apkRemovalPreparationPacketLimit {
		return nil, errors.New("APK no-effect request exceeds its bound")
	}
	if err := decodeAPKTransitionJSON(raw, &request); err != nil {
		return nil, err
	}
	canonical, err := apkExecutionJSON(request)
	if err != nil || !bytes.Equal(canonical, raw) || b == nil || b.owner != b || b.preparationStore == nil {
		return nil, errors.Join(errors.New("APK no-effect request cannot adopt original supervisor custody"), err)
	}
	return b.preparationStore.finishNoEffect(ctx, b, stop, request)
}

func (w *apkRemovalPreparationStore) finishNoEffect(ctx context.Context, b *apkRemovalGuardedSupervisorBootstrap, stop *apkRemovalFamilyLockStop, request apkNoEffectRequest) (raw []byte, result error) {
	if w == nil {
		return nil, errors.New("APK no-effect terminal lacks original supervisor store")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.owner != w || w.bootstrap != b || w.stop != stop || w.failed || w.closed || w.terminal || w.noEffect != nil || w.retirement != nil || w.sequence != 1 || w.scope.Purpose != apkRemovalAbsentImagePurpose || w.state != (apkRemovalPreparationJournalState{}) {
		return nil, errors.New("APK no-effect terminal cannot follow any effect authorization or failed publication")
	}
	n := &apkNoEffectStore{store: w, request: request}
	n.owner = n
	w.noEffect = n
	defer func() {
		if result != nil {
			w.failed = true
		}
	}()
	if err := w.checkPeer(ctx, false); err != nil {
		return nil, err
	}
	if err := w.check(ctx); err != nil {
		return nil, err
	}
	if request.Schema != apkNoEffectRequestSchema || request.Operation != "no-effect-terminal" || request.Sequence != 2 || request.PreviousSHA256 != w.tail || !validSHA256(request.Challenge) || w.challenges[request.Challenge] || len(w.scope.Images) != 3 {
		return nil, errors.New("APK no-effect request differs from its exact initial intent")
	}
	for i, image := range request.Images {
		if image != w.scope.Images[i].Original {
			return nil, errors.New("APK no-effect terminal changes an original image tuple")
		}
	}
	w.challenges[request.Challenge] = true
	receipt := apkNoEffectReceipt{Schema: apkNoEffectReceiptSchema, Transaction: w.transaction, Sequence: 2, PreviousSHA256: w.tail, ScopeSHA256: w.scopeDigest, Original: b.original.offer, Request: request, Outcome: "unchanged-images-no-effects"}
	raw, err := apkExecutionJSON(receipt)
	if err != nil || len(raw) > apkRemovalPreparationPacketLimit {
		return nil, errors.Join(errors.New("APK no-effect receipt exceeds its bound"), err)
	}
	if err := w.publishReceiptBytes(ctx, 2, w.tail, raw, false); err != nil {
		return nil, err
	}
	w.sequence, w.tail, w.terminal = 2, apkTransitionDigest(raw), true
	if err := w.check(ctx); err != nil {
		return nil, err
	}
	if err := w.checkPeer(ctx, false); err != nil {
		return nil, err
	}
	n.confirmed = true
	return apkExecutionJSON(apkRemovalPreparationJournalResponse{Schema: apkNoEffectResponseSchema, Operation: request.Operation, Challenge: request.Challenge, Sequence: 2, PreviousSHA256: request.PreviousSHA256, ReceiptSHA256: w.tail, HeadSHA256: apkTransitionDigest(w.headRaw), Transaction: w.transaction})
}
