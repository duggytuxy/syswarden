//go:build linux && amd64

package system

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Real write leases, chmod/fsync and a credential-bearing local socket exercise
// receipt retention. This fixture has no complete source/native custody and
// cannot authorize production preparation, restoration or retirement.
func apkPreparationSettlementFixture(t *testing.T, operation string) (context.Context, *apkRemovalPreparationJournal, apkRemovalPreparationJournalResponse) {
	t.Helper()
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	_, images := retainedRemovalConsumerFixture(t)
	if err := images[0].commitRetainingLease(ctx); err != nil {
		t.Fatal(err)
	}
	if operation == "restored" {
		if err := images[0].restoreRetainingLease(ctx); err != nil {
			t.Fatal(err)
		}
	}
	left, right, err := newAPKRemovalDispatchSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	c := &apkRemovalConsumerCustody{kept: &apkRemovalKeeperStoppedLock{supervisorHandle: handle}, launch: &apkRemovalKeeperSupervisorLaunch{supervisor: peer, socket: left}}
	intent := &apkRemovalPreparationIntent{claimed: true, consumers: c}
	p := &apkRemovalExecutionPreparation{consumers: c, intent: intent, images: images, failed: true}
	p.owner = p
	c.preparation = p
	j := &apkRemovalPreparationJournal{consumers: c, intent: intent, ordinaryUnsettled: true}
	j.owner, p.journal = j, j
	image := images[0].image.fenced
	request := apkRemovalPreparationJournalRequest{Operation: operation, Challenge: strings.Repeat("a", 64), Sequence: 3, PreviousSHA256: strings.Repeat("b", 64), Index: 0, Image: &image}
	j.pending = &apkRemovalPreparationPending{request: request, delivered: true}
	response := apkRemovalPreparationJournalResponse{Schema: apkRemovalPreparationResponseSchema, Operation: operation, Challenge: request.Challenge, Sequence: request.Sequence, PreviousSHA256: request.PreviousSHA256, ReceiptSHA256: strings.Repeat("c", 64), HeadSHA256: strings.Repeat("d", 64), Transaction: "attempt-" + strings.Repeat("e", 64)}
	raw, err := apkExecutionJSON(response)
	if err != nil {
		t.Fatal(err)
	}
	if err := sendAPKRemovalDispatchPacket(ctx, right, raw, nil); err != nil {
		t.Fatal(err)
	}
	return ctx, j, response
}

func TestAPKPreparationSettledReceiptSurvivesTrailingValidationFailure(t *testing.T) {
	for _, operation := range []string{"fenced", "restored"} {
		t.Run(operation, func(t *testing.T) {
			ctx, j, response := apkPreparationSettlementFixture(t, operation)
			if err := j.settle(ctx, false); err == nil {
				t.Fatal("incomplete native custody unexpectedly validated")
			}
			p := j.consumers.preparation
			retained := p.fencedReceipts[0]
			if operation == "restored" {
				retained = p.restoredReceipts[0]
			}
			if !retained || !p.failed || p.applied || p.restored || j.pending != nil || j.ordinaryUnsettled || j.sequence != response.Sequence || j.tail != response.ReceiptSHA256 {
				t.Fatal("exact ACK was lost or became operation authority")
			}
			if err := j.validate(ctx, j.consumers); err == nil {
				t.Fatal("retained receipt manufactured live authority")
			}
		})
	}
}

func TestAPKPreparationCanceledReceiptSettlesOnlyOriginalLateACK(t *testing.T) {
	ctx, j, response := apkPreparationSettlementFixture(t, "fenced")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := j.settle(canceled, false); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled original receive did not refuse", err)
	}
	if j.pending == nil || j.pending.consumed || j.consumers.preparation.fencedReceipts[0] || !j.ordinaryUnsettled {
		t.Fatal("canceled receive invented a settled receipt")
	}
	if err := j.settle(ctx, true); !errors.Is(err, context.Canceled) {
		t.Fatal("late ACK erased the original cancellation", err)
	}
	if j.pending != nil || j.ordinaryUnsettled || !j.consumers.preparation.fencedReceipts[0] || j.tail != response.ReceiptSHA256 || !j.consumers.preparation.failed {
		t.Fatal("original late ACK did not retain exact physical knowledge")
	}
}

func TestAPKPreparationUnadmittedReceiptCannotCreateEffectKnowledge(t *testing.T) {
	for _, kind := range []string{"wrong-challenge", "undelivered", "changed-image", "copied-preparation"} {
		t.Run(kind, func(t *testing.T) {
			ctx, j, _ := apkPreparationSettlementFixture(t, "fenced")
			switch kind {
			case "wrong-challenge":
				j.pending.request.Challenge = strings.Repeat("f", 64)
			case "undelivered":
				j.pending.delivered = false
				j.pending.failure = context.Canceled
			case "changed-image":
				j.pending.request.Image.Identity.Inode++
			case "copied-preparation":
				copy := *j.consumers.preparation
				j.consumers.preparation = &copy
			}
			if err := j.settle(ctx, true); err == nil {
				t.Fatal("invalid or undelivered response was adopted")
			}
			if j.consumers.preparation.fencedReceipts != [3]bool{} {
				t.Fatal("unadmitted response invented effect knowledge")
			}
		})
	}
}

func TestAPKPreparationWorkCutoverPrecedesPendingIntent(t *testing.T) {
	ctx, peer, handle := apkRemovalDispatchTestPeer(t)
	now, err := apkRemovalPreparationBootNano()
	if err != nil {
		t.Fatal(err)
	}
	c := &apkRemovalConsumerCustody{kept: &apkRemovalKeeperStoppedLock{supervisorHandle: handle}, launch: &apkRemovalKeeperSupervisorLaunch{supervisor: peer}}
	j := &apkRemovalPreparationJournal{consumers: c, intent: &apkRemovalPreparationIntent{record: apkRemovalPreparationRecord{DeadlineBootNano: now + int64(119*time.Second)}}}
	j.owner = j
	if err := j.exchange(ctx, apkRemovalPreparationJournalRequest{Operation: "fence-intent", Index: 0}); !errors.Is(err, errAPKRemovalPreparationWorkCutover) {
		t.Fatal("settled-boundary admission did not refuse", err)
	}
	if j.pending != nil || j.ordinaryUnsettled || j.effectAttempted || j.sequence != 0 || !j.failed || ctx.Err() != nil {
		t.Fatal("scheduling refusal created debt or canceled original custody")
	}
}
