//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
)

// This is retained only on the original keeper journal. Catalog inspection
// cannot construct it or settle it. Delivery, durable publication knowledge and
// acknowledgment are separate from the keeper's continuing lease integrity.
type apkRetirementKeeper struct {
	owner                        *apkRetirementKeeper
	journal                      *apkRemovalPreparationJournal
	preparation                  *apkRemovalExecutionPreparation
	request                      apkRetirementRequest
	raw                          []byte
	delivered, consumed, settled bool
	response                     *apkRemovalDispatchReceived
	receipt                      apkRetirementResponse
	disposition                  apkRemovalRetirementDisposition
	failure                      error
}

func (j *apkRemovalPreparationJournal) RetireTerminal(ctx context.Context, c *apkRemovalConsumerCustody) (result error) {
	if j == nil {
		return apkRemovalPreparationStageFailure("retirement-preflight", errors.New("APK retirement has no original keeper journal"))
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.owner != j || c == nil || !c.original() || j.consumers != c || c.preparation == nil || c.preparation.journal != j || !c.preparation.originalAbsent(c) || j.retirement != nil {
		return apkRemovalPreparationStageFailure("retirement-preflight", errors.New("APK retirement is one-shot and requires the original keeper preparation"))
	}
	p := c.preparation
	r := &apkRetirementKeeper{journal: j, preparation: p, disposition: apkRemovalRetirementPending}
	r.owner = r
	j.retirement = r
	sendAttempted := false
	defer func() {
		if result != nil {
			result = apkRemovalPreparationStageFailure(r.refusalStage(sendAttempted), result)
			j.failed = true
			r.failure = errors.Join(r.failure, result)
		}
	}()
	prefix := p.prefixRestored && j.prefixTerminalAcknowledged(c, p)
	noEffect := p.noEffect && j.noEffectAcknowledged(c, p)
	requestSchema := apkRetirementRequestSchema
	if j.scope.Purpose == apkRemovalFirstHookPurpose {
		requestSchema = apkFirstHookRetirementRequestSchema
		if prefix || noEffect || c.firstHook == nil || !c.firstHook.ready {
			return errors.New("APK first-hook retirement requires its original held phase")
		}
	}
	if prefix {
		requestSchema = apkPrefixRetirementRequestSchema
		if _, _, err := j.validatePrefix(ctx, c, -1, "terminal"); err != nil {
			return err
		}
		if j.pending != nil || !p.retirementAttempted || p.exclusionEnded {
			return errors.New("APK prefix retirement lacks its settled original terminal")
		}
	} else if noEffect {
		requestSchema = apkNoEffectRetirementRequestSchema
		if _, err := j.validateNoEffect(ctx, c); err != nil {
			return err
		}
		if j.pending != nil || !p.retirementAttempted || p.exclusionEnded {
			return errors.New("APK no-effect retirement lacks its settled original terminal")
		}
	} else {
		if err := j.validate(ctx, c); err != nil {
			return err
		}
		if !j.terminal || j.sequence != apkRemovalPreparationTerminalSequence(j.scope) || j.pending != nil || !p.restored || p.restoredReceipts != [3]bool{true, true, true} || !p.retirementAttempted || p.exclusionEnded || p.failed {
			return errors.New("APK retirement precedes exact settled restoration or follows a failed attempt")
		}
		if err := p.validateImageLeases(ctx, c); err != nil {
			return err
		}
	}
	_, scopeDigest, err := j.scope.canonical()
	if err != nil {
		return err
	}
	challenge, err := apkRemovalDispatchChallenge()
	if err != nil {
		return err
	}
	r.request = apkRetirementRequest{Schema: requestSchema, Operation: "retire-terminal", Challenge: challenge, Transaction: j.transaction, JournalSequence: j.sequence, JournalTail: j.tail, ScopeSHA256: scopeDigest}
	r.raw, err = apkExecutionJSON(r.request)
	if err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, c.kept.supervisorHandle, c.launch.supervisor); err != nil {
		return err
	}
	sendAttempted = true
	r.delivered, err = sendAPKRemovalDispatchPacketOutcome(ctx, c.launch.socket, r.raw, nil)
	if err != nil {
		return err
	}
	return j.settleRetirement(ctx, false)
}

// A consumed packet identifies the start of keeper readback. The keeper has
// no observation of a particular supervisor disk operation before a valid ACK.
func (r *apkRetirementKeeper) refusalStage(sendAttempted bool) string {
	switch {
	case !sendAttempted:
		return "retirement-preflight"
	case !r.delivered:
		return "retirement-request"
	case !r.consumed:
		return "retirement-response"
	case r.disposition != apkRemovalRetirementAcknowledged:
		return "retirement-response-readback"
	default:
		return "retirement-post-ack"
	}
}

// Called with j.mu held. Cleanup receives at most the original pending response;
// it never resends the terminal request or authorizes any further image effect.
func (j *apkRemovalPreparationJournal) settleRetirement(ctx context.Context, cleanup bool) error {
	r := j.retirement
	if r == nil || r.settled {
		return nil
	}
	if r.owner != r || r.journal != j || r.preparation != j.consumers.preparation {
		return errors.New("APK retirement settlement lost its original packet owner")
	}
	if !r.delivered {
		r.settled = true
		return r.failure
	}
	if !r.consumed {
		c := j.consumers
		packet, consumed, err := receiveAPKRemovalDispatchPacketInventoryOutcome(ctx, c.launch.socket, c.launch.supervisor, c.kept.supervisorHandle, []int{0})
		r.response, r.consumed = packet, consumed
		r.failure = errors.Join(r.failure, err)
		if !consumed {
			return r.failure
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(r.failure, err)
	}
	if err := validateAPKRemovalProcessHandle(ctx, j.consumers.kept.supervisorHandle, j.consumers.launch.supervisor); err != nil {
		return errors.Join(r.failure, err)
	}
	if r.response == nil {
		r.settled = true
		return errors.Join(errors.New("APK retirement response was consumed without admitted original credentials"), r.failure)
	}
	value, err := decodeAPKRetirementResponse(r.response.raw, r.request, r.raw)
	closeErr := r.response.Close()
	r.settled = true
	if err != nil {
		return errors.Join(r.failure, err, closeErr)
	}
	r.receipt = value
	// The authenticated supervisor confirms its actual successful fsync sequence.
	// A close failure retains durable knowledge without pretending full settlement.
	r.disposition = apkRemovalRetirementDurable
	if closeErr != nil {
		return errors.Join(r.failure, closeErr)
	}
	r.disposition = apkRemovalRetirementAcknowledged
	// A late ACK is cleanup knowledge even when a trailing context or original
	// lease check failed. It must not turn that failed exclusion interval into a pass.
	if r.failure != nil {
		return r.failure
	}
	if cleanup {
		return nil
	}
	if r.request.Schema == apkPrefixRetirementRequestSchema {
		_, _, err := j.validatePrefix(ctx, j.consumers, -1, "terminal")
		return err
	}
	if r.request.Schema == apkNoEffectRetirementRequestSchema {
		_, err := j.validateNoEffect(ctx, j.consumers)
		return err
	}
	return r.preparation.validateImageLeases(ctx, j.consumers)
}

// This decoder returns detached data only. The caller must first establish the
// original credential-bearing packet and live original supervisor association.
func decodeAPKRetirementResponse(raw []byte, request apkRetirementRequest, requestRaw []byte) (apkRetirementResponse, error) {
	var response apkRetirementResponse
	expected, requestErr := apkExecutionJSON(request)
	if requestErr != nil || validateAPKRetirementRequest(request) != nil || !bytes.Equal(expected, requestRaw) {
		return response, errors.New("APK retirement response request bytes are detached")
	}
	if len(raw) == 0 || len(raw) > apkRemovalPreparationPacketLimit {
		return response, errors.New("APK retirement response exceeds its fixed bound")
	}
	err := decodeAPKTransitionJSON(raw, &response)
	canonical, canonicalErr := apkExecutionJSON(response)
	if err != nil || canonicalErr != nil || !bytes.Equal(raw, canonical) || response.Schema != apkRetirementResponseSchemaFor(request) || response.Operation != request.Operation || response.Operation != "retire-terminal" || response.Challenge != request.Challenge || response.RequestSHA256 != apkTransitionDigest(requestRaw) || response.Transaction != request.Transaction || response.ScopeSHA256 != request.ScopeSHA256 || !response.WriterConfirmed || !validSHA256(response.IntentSHA256) || !validSHA256(response.CommitSHA256) || !validSHA256(response.CatalogHeadSHA256) {
		return apkRetirementResponse{}, errors.Join(errors.New("APK retirement response differs from its exact original terminal request"), err, canonicalErr)
	}
	return response, nil
}

// Preparation operations are serialized by c.preparationMu. This getter does
// not acquire j.mu: CloseAfterReaping already holds it. It supplies cleanup
// knowledge only, never new effect or catalog-adoption authority.
func (j *apkRemovalPreparationJournal) retirementDisposition(c *apkRemovalConsumerCustody, p *apkRemovalExecutionPreparation) (apkRemovalRetirementDisposition, error) {
	if j == nil || j.owner != j || c == nil || !c.original() || j.consumers != c || p == nil || p.owner != p || p.consumers != c || c.preparation != p || p.journal != j || p.intent != j.intent {
		return apkRemovalRetirementNotRequested, errors.New("APK retirement disposition lacks its original preparation owner")
	}
	r := j.retirement
	if r == nil {
		return apkRemovalRetirementNotRequested, nil
	}
	if r.owner != r || r.journal != j || r.preparation != p {
		return apkRemovalRetirementNotRequested, errors.New("APK retirement disposition belongs to another original attempt")
	}
	return r.disposition, nil
}
