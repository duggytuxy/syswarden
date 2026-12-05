//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"sync"
)

// This is the original keeper's live reference to one independent original
// supervisor store. Hashes remain packet bindings, never standalone authority.
type apkRemovalPreparationJournal struct {
	owner                    *apkRemovalPreparationJournal
	mu                       sync.Mutex
	consumers                *apkRemovalConsumerCustody
	intent                   *apkRemovalPreparationIntent
	scope                    apkRemovalPreparationScope
	managers                 *apkRemovalPreparationManagers
	sequence                 uint64
	tail, transaction        string
	pending                  *apkRemovalPreparationPending
	retirement               *apkRetirementKeeper
	noEffect                 *apkNoEffectKeeper
	prefix                   *apkPrefixKeeper
	effectAttempted          bool
	ordinaryUnsettled        bool
	failed, terminal, closed bool
}

type apkRemovalPreparationPending struct {
	request                      apkRemovalPreparationJournalRequest
	raw                          []byte
	delivered, consumed, settled bool
	response                     *apkRemovalDispatchReceived
	failure                      error
}

func beginAPKRemovalPreparationJournal(ctx context.Context, c *apkRemovalConsumerCustody, p *apkRemovalPreparationIntent, scope apkRemovalPreparationScope) (*apkRemovalPreparationJournal, error) {
	if c == nil || c.preparation == nil || c.preparation.owner != c.preparation || c.preparation.consumers != c || c.preparation.intent != p || !reflect.DeepEqual(c.preparation.scope, scope) || c.preparation.journal != nil || p == nil || p.owner != p || !p.claimed || p.consumers != c {
		return nil, errors.New("APK preparation journal requires unused original claimed consumer custody")
	}
	j := &apkRemovalPreparationJournal{consumers: c, intent: p}
	j.owner = j
	c.preparation.journal = j
	raw, err := apkExecutionJSON(scope)
	if err == nil {
		err = decodeAPKTransitionJSON(raw, &j.scope)
	}
	if err != nil {
		j.failed = true
		return j, err
	}
	_, digest, err := j.scope.canonical()
	if err != nil || p.record.Approval != digest {
		j.failed = true
		return j, errors.Join(errors.New("APK preparation journal differs from exact approved scope"), err)
	}
	if err := j.validate(ctx, c); err != nil {
		j.failed = true
		return j, err
	}
	invocation := p.record
	if err := j.exchange(ctx, apkRemovalPreparationJournalRequest{Operation: "intent", Index: -1, Invocation: &invocation, Scope: &j.scope}); err != nil {
		return j, err
	}
	return j, nil
}

// The consumer serializes effects independently. Never scan or read-open image
// paths here: AuthorizeFence can run while the exact image write lease is held.
func (j *apkRemovalPreparationJournal) validate(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if j == nil || j.owner != j || j.consumers != c || c == nil || c.preparation == nil || c.preparation.journal != j || c.preparation.owner != c.preparation || c.preparation.consumers != c || c.preparation.intent != j.intent || !reflect.DeepEqual(c.preparation.scope, j.scope) || j.closed || j.failed || j.intent == nil || j.intent.consumers != c || !j.intent.claimed || ctx == nil {
		return errors.New("APK preparation journal lost its original keeper association")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK preparation journal requires a finite deadline")
	}
	if err := j.intent.validate(ctx, c); err != nil {
		return err
	}
	if apkRemovalImageOnlyPurpose(j.scope.Purpose) {
		return c.preparation.validateAcquiredImageLeases(ctx, c)
	}
	return nil
}

func (j *apkRemovalPreparationJournal) AuthorizeManagerNames(ctx context.Context, c *apkRemovalConsumerCustody, m *apkRemovalPreparationManagers) error {
	if err := j.validate(ctx, c); err != nil {
		return err
	}
	if apkRemovalImageOnlyPurpose(j.scope.Purpose) || m == nil || j.managers != nil || c.preparation.managers != m {
		return errors.New("APK manager-name authorization requires its original unused manager owner")
	}
	j.managers = m
	if err := m.validateJournalOwner(ctx, c); err != nil {
		j.failed = true
		return err
	}
	return j.exchange(ctx, apkRemovalPreparationJournalRequest{Operation: "manager-names", Index: -1})
}

func (j *apkRemovalPreparationJournal) managerProgress(ctx context.Context, c *apkRemovalConsumerCustody, m *apkRemovalPreparationManagers, index int, phase string) error {
	if err := j.validate(ctx, c); err != nil {
		return err
	}
	if m == nil || j.managers != m || c.preparation.managers != m || index < 0 || index >= 2 {
		return errors.New("APK manager progress differs from original concrete owner")
	}
	row, err := m.journalObservation(ctx, c, index, phase)
	if err != nil {
		j.failed = true
		return err
	}
	return j.exchange(ctx, apkRemovalPreparationJournalRequest{Operation: "manager-" + phase, Index: index, Manager: &row})
}
func (j *apkRemovalPreparationJournal) RecordManagerCreated(ctx context.Context, c *apkRemovalConsumerCustody, m *apkRemovalPreparationManagers, index int) error {
	return j.managerProgress(ctx, c, m, index, "created")
}
func (j *apkRemovalPreparationJournal) RecordManagerAcquired(ctx context.Context, c *apkRemovalConsumerCustody, m *apkRemovalPreparationManagers, index int) error {
	return j.managerProgress(ctx, c, m, index, "acquired")
}

func (j *apkRemovalPreparationJournal) imageProgress(ctx context.Context, c *apkRemovalConsumerCustody, index int, expected nativeActivationRuntimeFile, phase, operation string) error {
	if err := j.validate(ctx, c); err != nil {
		return err
	}
	if index < 0 || index >= 3 {
		return errors.New("APK preparation image index is outside its exact scope")
	}
	actual, err := c.preparation.journalImageObservation(ctx, c, index, phase)
	if err != nil || actual != expected {
		j.failed = true
		return errors.Join(errors.New("APK preparation image differs from its original retained physical observation"), err)
	}
	return j.exchange(ctx, apkRemovalPreparationJournalRequest{Operation: operation, Index: index, Image: &actual})
}
func (j *apkRemovalPreparationJournal) AuthorizeFence(ctx context.Context, c *apkRemovalConsumerCustody, index int, expected nativeActivationRuntimeFile) error {
	return j.imageProgress(ctx, c, index, expected, "before-fence", "fence-intent")
}
func (j *apkRemovalPreparationJournal) RecordFenced(ctx context.Context, c *apkRemovalConsumerCustody, index int, observed nativeActivationRuntimeFile) error {
	return j.imageProgress(ctx, c, index, observed, "after-fence", "fenced")
}
func (j *apkRemovalPreparationJournal) AuthorizeRestore(ctx context.Context, c *apkRemovalConsumerCustody, index int, expected nativeActivationRuntimeFile) error {
	return j.imageProgress(ctx, c, index, expected, "before-restore", "restore-intent")
}
func (j *apkRemovalPreparationJournal) RecordRestored(ctx context.Context, c *apkRemovalConsumerCustody, index int, observed nativeActivationRuntimeFile) error {
	return j.imageProgress(ctx, c, index, observed, "after-restore", "restored")
}
func (j *apkRemovalPreparationJournal) FinishRestoration(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if err := j.validate(ctx, c); err != nil {
		return apkRemovalPreparationStageFailure("terminal-request", err)
	}
	if err := j.exchange(ctx, apkRemovalPreparationJournalRequest{Operation: "terminal", Index: -1}); err != nil {
		return err
	}
	j.terminal = true
	return nil
}

func (j *apkRemovalPreparationJournal) exchange(ctx context.Context, request apkRemovalPreparationJournalRequest) (result error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var pending *apkRemovalPreparationPending
	defer func() {
		if result != nil {
			j.failed = true
			if request.Operation == "terminal" {
				result = apkRemovalPreparationStageFailure(pending.terminalRefusalStage(j.sequence), result)
			}
		}
	}()
	if j.owner != j || j.failed || j.closed || j.terminal || j.pending != nil || j.prefix != nil {
		return errors.New("APK preparation exchange cannot replay or replace an unsettled operation")
	}
	if request.Operation != "intent" && request.Operation != "fence-intent" && request.Operation != "first-hook-intent" {
		j.effectAttempted = true
	}
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	request.Schema, _, _, _ = apkRemovalPreparationSchemas(j.scope)
	request.Challenge = challenge
	request.Sequence = j.sequence + 1
	request.PreviousSHA256 = j.tail
	raw, err := apkExecutionJSON(request)
	if err != nil || len(raw) > apkRemovalPreparationPacketLimit {
		return errors.Join(errors.New("APK preparation request exceeds its fixed bound"), err)
	}
	// Detach the exact request before delivery. Mutation of a caller slice must
	// not change later response binding or the pending cleanup settlement.
	var detached apkRemovalPreparationJournalRequest
	if err := decodeAPKTransitionJSON(raw, &detached); err != nil {
		return err
	}
	c := j.consumers
	if request.Operation == "fence-intent" || request.Operation == "first-hook-intent" {
		if err := validateAPKRemovalProcessHandle(ctx, c.kept.supervisorHandle, c.launch.supervisor); err != nil {
			return err
		}
		// Validation may be slow. Admit no new fence unit after the original
		// cutoff, and leave no pending intent when this scheduling check refuses.
		if err := checkAPKRemovalPreparationWork(j.intent.record); err != nil {
			return err
		}
		j.effectAttempted = true
	}
	pending = &apkRemovalPreparationPending{request: detached, raw: bytes.Clone(raw)}
	j.pending = pending
	j.ordinaryUnsettled = true
	if request.Operation != "fence-intent" && request.Operation != "first-hook-intent" {
		if err := validateAPKRemovalProcessHandle(ctx, c.kept.supervisorHandle, c.launch.supervisor); err != nil {
			pending.failure = err
			return err
		}
	}
	pending.delivered, err = sendAPKRemovalDispatchPacketOutcome(ctx, c.launch.socket, raw, nil)
	if err != nil {
		pending.failure = err
		return err
	}
	return j.settle(ctx, false)
}

// Advancing the keeper's sequence requires its admitted original response.
// A disk checkpoint on its own cannot establish that the keeper got the ACK.
func (p *apkRemovalPreparationPending) terminalRefusalStage(sequence uint64) string {
	if p == nil || !p.delivered {
		return "terminal-request"
	}
	if p.settled && sequence == p.request.Sequence {
		return "terminal-post-ack"
	}
	return "terminal-ack"
}

// Called with j.mu held. A consumed packet is never reread, even if ancillary
// admission or final peer/context validation refused it. A delivered request is
// never resent. Fresh cleanup can only settle the original pending response.
func (j *apkRemovalPreparationJournal) settle(ctx context.Context, cleanup bool) error {
	p := j.pending
	if p == nil {
		return nil
	}
	if !p.delivered {
		p.settled = true
		j.pending = nil
		return p.failure
	}
	if !p.consumed {
		c := j.consumers
		packet, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(ctx, c.launch.socket, c.launch.supervisor, c.kept.supervisorHandle, []int{0})
		p.consumed, p.response = consumed, packet
		p.failure = errors.Join(p.failure, err)
		if !consumed {
			return p.failure
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(p.failure, err)
	}
	// A consumed admitted packet remains retained across a late failure. Only
	// a fresh proof of the same actual supervisor can settle its durable tail.
	if err := validateAPKRemovalProcessHandle(ctx, j.consumers.kept.supervisorHandle, j.consumers.launch.supervisor); err != nil {
		return errors.Join(p.failure, err)
	}
	if p.response == nil {
		p.settled = true
		j.pending = nil
		return errors.Join(errors.New("APK preparation response was consumed without admitted credentials"), p.failure)
	}
	var response apkRemovalPreparationJournalResponse
	err := decodeAPKTransitionJSON(p.response.raw, &response)
	canonical, canonicalErr := apkExecutionJSON(response)
	closeErr := p.response.Close()
	request := p.request
	_, responseSchema, _, _ := apkRemovalPreparationSchemas(j.scope)
	valid := err == nil && canonicalErr == nil && closeErr == nil && bytes.Equal(canonical, p.response.raw) && response.Schema == responseSchema && response.Operation == request.Operation && response.Challenge == request.Challenge && response.Sequence == request.Sequence && response.PreviousSHA256 == request.PreviousSHA256 && validSHA256(response.ReceiptSHA256) && validSHA256(response.HeadSHA256) && validAPKRemovalPreparationTransaction(response.Transaction) && (j.transaction == "" || response.Transaction == j.transaction)
	p.settled = true
	j.pending = nil
	if !valid {
		return errors.Join(errors.New("APK preparation response differs from its exact original request and durable tail"), p.failure, err, canonicalErr, closeErr)
	}
	j.sequence, j.tail, j.transaction = response.Sequence, response.ReceiptSHA256, response.Transaction
	j.ordinaryUnsettled = false
	if err := j.retainSettledImageReceipt(request); err != nil {
		return errors.Join(err, p.failure)
	}
	if p.failure != nil {
		return p.failure
	}
	if cleanup {
		return nil
	}
	return j.validate(ctx, j.consumers)
}

// An admitted exact ACK retains knowledge of the original physical operation
// even when later live validation fails. These markers never grant custody or
// clear an error; same-owner restoration still independently checks everything.
func (j *apkRemovalPreparationJournal) retainSettledImageReceipt(request apkRemovalPreparationJournalRequest) error {
	if request.Operation != "fenced" && request.Operation != "restored" {
		return nil
	}
	if j == nil || j.owner != j || j.consumers == nil || j.consumers.preparation == nil {
		return errors.New("APK settled image receipt lost its original preparation")
	}
	p := j.consumers.preparation
	i := request.Index
	if p.owner != p || p.consumers != j.consumers || p.journal != j || p.intent != j.intent || i < 0 || i >= len(p.images) || request.Image == nil {
		return errors.New("APK settled image receipt has a different original association")
	}
	a := p.images[i]
	if !a.original() || !a.committed || a.image.fenced != *request.Image || request.Operation == "restored" && (!a.restored || !a.restoreAttempted || !a.restoreApplied || !a.restoreSynced) {
		return errors.New("APK settled image receipt differs from its original completed effect")
	}
	if request.Operation == "fenced" {
		p.fencedReceipts[i] = true
	} else {
		p.restoredReceipts[i] = true
	}
	return nil
}

func (j *apkRemovalPreparationJournal) DrainBeforeAbort(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.owner != j || j.consumers != c || c == nil || !c.original() || c.preparation == nil || c.preparation.journal != j || ctx == nil || ctx.Err() != nil {
		return errors.New("APK preparation response settlement lacks its original keeper")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("APK preparation response settlement requires finite cleanup")
	}
	if err := j.settle(ctx, true); err != nil {
		return err
	}
	if err := j.settleNoEffect(ctx, true); err != nil {
		return err
	}
	if err := j.settlePrefix(ctx); err != nil {
		return err
	}
	return j.settleRetirement(ctx, true)
}

func (j *apkRemovalPreparationJournal) CloseAfterReaping(ctx context.Context, c *apkRemovalConsumerCustody) error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.owner != j || j.consumers != c || c == nil || !c.original() || c.preparation == nil || c.preparation.journal != j {
		return errors.New("copied APK preparation journal cannot close original keeper custody")
	}
	if j.closed {
		return nil
	}
	acknowledged := false
	if apkRemovalImageOnlyPurpose(j.scope.Purpose) {
		disposition, err := j.retirementDisposition(c, c.preparation)
		if err != nil {
			return err
		}
		acknowledged = disposition == apkRemovalRetirementAcknowledged
	}
	if !j.terminal || j.failed && !acknowledged || apkRemovalImageOnlyPurpose(j.scope.Purpose) && !acknowledged || j.pending != nil || ctx == nil || ctx.Err() != nil {
		return errors.New("APK preparation journal retains unsettled effect or response debt")
	}
	c.launch.state.mu.Lock()
	reaped := c.launch.state.abortAttempted && c.launch.state.childrenReaped && c.launch.state.closed
	c.launch.state.mu.Unlock()
	if !reaped {
		return errors.New("APK preparation journal closure precedes actual original reaping")
	}
	j.closed = true
	return nil
}

// Only exact scope equality is relevant here, never a self-reported digest.
func (j *apkRemovalPreparationJournal) sameScope(scope apkRemovalPreparationScope) bool {
	return j != nil && j.owner == j && reflect.DeepEqual(j.scope, scope)
}
