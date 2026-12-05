//go:build linux && amd64

package system

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestAPKPreparationTerminalRefusalStages(t *testing.T) {
	const private = "/private/test-journal"
	deadline := errors.Join(errors.New(private), context.DeadlineExceeded)
	request := refusalRequestFixture()
	check := func(stage, want string) {
		t.Helper()
		refusal := newAPKRemovalPreparationRefusal(request, apkRemovalPreparationStageFailure(stage, deadline))
		raw, err := apkExecutionJSON(refusal)
		if err != nil || refusal.Stage != want || refusal.Class != "deadline" || validateAPKRemovalPreparationRefusal(refusal, request, raw) != nil || bytes.Contains(raw, []byte(private)) {
			t.Fatalf("invalid public refusal for %q: stage=%q class=%q err=%v", want, refusal.Stage, refusal.Class, err)
		}
	}
	var terminal *apkRemovalPreparationPending
	check(terminal.terminalRefusalStage(15), "terminal-request")
	terminal = &apkRemovalPreparationPending{request: apkRemovalPreparationJournalRequest{Operation: "terminal", Sequence: 16}, delivered: true}
	check(terminal.terminalRefusalStage(15), "terminal-ack")
	terminal.consumed, terminal.settled = true, true
	check(terminal.terminalRefusalStage(15), "terminal-ack")
	check(terminal.terminalRefusalStage(16), "terminal-post-ack")

	retirement := &apkRetirementKeeper{disposition: apkRemovalRetirementPending}
	check(retirement.refusalStage(false), "retirement-preflight")
	check(retirement.refusalStage(true), "retirement-request")
	retirement.delivered = true
	check(retirement.refusalStage(true), "retirement-response")
	retirement.consumed = true
	check(retirement.refusalStage(true), "retirement-response-readback")
	retirement.disposition = apkRemovalRetirementDurable
	check(retirement.refusalStage(true), "retirement-response-readback")
	retirement.disposition = apkRemovalRetirementAcknowledged
	check(retirement.refusalStage(true), "retirement-post-ack")

	remote := &apkRemovalFirstHookRefusalError{refusal: apkRemovalFirstHookRefusal{Stage: "first-hook-accept", Class: "first-hook-helper-argv"}}
	got := newAPKRemovalPreparationRefusal(request, errors.Join(apkRemovalPreparationStageFailure("terminal-ack", deadline), remote))
	if got.Stage != remote.refusal.Stage || got.Class != remote.refusal.Class {
		t.Fatal("cleanup deadline replaced the original authenticated first-hook refusal")
	}
}
