//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// Both readings are within the challenge window. The enrollment has its own
// steady clock. Reopening the journal must preserve every original record.
func TestSSHRestorationClockAcrossIssuanceRead(t *testing.T) {
	for _, retry := range []bool{false, true} {
		x := newHybridRestorationFixture(t, testMLKEM, retry)
		reopen := func() {
			if retry {
				restorationGenerationSelect(t, x.restoredAccessFixtureState, x.pins.GenerationSHA256)
			} else {
				x.reopen(t)
			}
		}
		rolledBack := func() func() time.Time {
			first := true
			return func() time.Time {
				if first {
					first = false
					return x.now.Add(time.Nanosecond)
				}
				return x.now
			}
		}
		inspect := func(record string, clock func() time.Time) (RestoredAccessInspection, error) {
			return inspectSSHAuthorizedRestoredAccess(t.Context(), x.journal, x.pins.PlanSHA256, x.recovery,
				x.deps.parserDigest, x.run, x.deps.checkParser, x.observe, x.authority, x.pins.IssuanceSHA256, x.issuedImage, record, clock)
		}
		reopen()
		if got, err := inspect("", rolledBack()); !errors.Is(err, ErrInventoryChanged) || got != (RestoredAccessInspection{}) {
			t.Fatal("clock reversal returned an issuance observation", err)
		}
		stored, err := recordSSHAuthorizedRestoredAccessEvidence(t.Context(), x.journal, x.pins.PlanSHA256, x.recovery,
			x.deps.parserDigest, x.run, x.deps.checkParser, x.observe, x.authority, x.pins.IssuanceSHA256, x.issuedImage, x.receipt, rolledBack())
		if !errors.Is(err, ErrInventoryChanged) || stored != (sshAccessEvidenceResult{}) {
			t.Fatal("clock reversal reached the restored receipt writer", err)
		}
		reopen()
		stored, err = x.record(t.Context(), x.pins.IssuanceSHA256, x.receipt)
		if err != nil || !stored.RecordDurable || !stored.RecoveryRequired {
			t.Fatal("refusal changed the single-use slot", err)
		}
		reopen()
		if got, err := inspect(stored.RecordSHA256, rolledBack()); !errors.Is(err, ErrInventoryChanged) || got != (RestoredAccessInspection{}) {
			t.Fatal("clock reversal returned a receipt observation", err)
		}
		if got, err := inspect(stored.RecordSHA256, func() time.Time { return x.now }); err != nil || !got.ReceiptObserved || !got.RecoveryRequired {
			t.Fatal("stable observation lost the original restored receipt", err)
		}
		x.assertHistory(t)
	}
}

// Simulate a change limited to one administrator context. Neither the global
// configuration nor the process or socket observations change.
func driftAfterListener(x *sshIssuanceFixture, index, at int) (sshParserRun, sshEndpointObserver) {
	argument := x.plan.intent.Contexts[index].sshdArgument()
	calls := 0
	run := func(ctx context.Context, image *parserImage, mode, access string) ([]byte, error) {
		out, err := x.run(ctx, image, mode, access)
		if err == nil && calls >= at && image == nil && mode == "effective" && access == argument {
			if bytes.Contains(out, []byte("allowtcpforwarding yes")) {
				return bytes.Replace(out, []byte("allowtcpforwarding yes"), []byte("allowtcpforwarding no"), 1), nil
			}
			return bytes.Replace(out, []byte("allowtcpforwarding no"), []byte("allowtcpforwarding yes"), 1), nil
		}
		return out, err
	}
	observe := func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
		calls++
		return x.observe(ctx, expected, guard)
	}
	return run, observe
}

func TestSSHAdministratorContextAfterListenerCheck(t *testing.T) {
	x := newHybridActivationFixture(t, testClassical, true)
	for _, index := range []int{0, 1} {
		got, err := x.review(t, HybridRequireKEX, func(s *sshAccessSession) {
			s.run, s.observe = driftAfterListener(x.sshIssuanceFixture, index, 3)
		})
		if !errors.Is(err, ErrInventoryChanged) || errors.Is(err, ErrHybridKEXPolicy) || got != nil {
			t.Fatal("late configuration change returned fallback diagnostics", err)
		}
		x.reopen(t)
		run, observe := driftAfterListener(x.sshIssuanceFixture, index, 3)
		result, err := recordSSHAuthorizedAccessEvidence(t.Context(), x.journal, x.pins.PlanSHA256, x.deps.parserDigest,
			run, x.deps.checkParser, observe, x.authority, x.pins.IssuanceSHA256, x.issuedImage, x.receipt, func() time.Time { return x.now })
		if !errors.Is(err, ErrInventoryChanged) || result != (sshAccessEvidenceResult{}) {
			t.Fatal("late configuration change reached the activation writer", err)
		}
	}
	if got, err := x.record(t, x.pins.IssuanceSHA256, x.receipt); err != nil || !got.RecordDurable {
		t.Fatal("unchanged access could not be recorded", err)
	}
	y := newHybridRestorationFixture(t, testMLKEM, false)
	// The fourth sample follows durable publication. Preserve that fact
	// while refusing success and preventing replay after a fresh open.
	run, observe := driftAfterListener(y.sshIssuanceFixture, 1, 4)
	result, err := recordSSHAuthorizedRestoredAccessEvidence(t.Context(), y.journal, y.pins.PlanSHA256, y.recovery, y.deps.parserDigest,
		run, y.deps.checkParser, observe, y.authority, y.pins.IssuanceSHA256, y.issuedImage, y.receipt, func() time.Time { return y.now })
	if !errors.Is(err, ErrInventoryChanged) || !result.RecordDurable || !result.RecoveryRequired {
		t.Fatal("late restoration drift hid the occupied receipt slot", err)
	}
	y.reopen(t)
	if repeated, err := y.record(t.Context(), y.pins.IssuanceSHA256, y.receipt); err == nil || repeated.RecordDurable {
		t.Fatal("occupied restoration slot replayed")
	}
	y.assertHistory(t)
}

func TestSSHRecheckRequiresCapturedArgument(t *testing.T) {
	original := accessContext{ID: "admin", Route: "direct", User: "admin", Host: "host.example", Address: "2001:db8::1", LocalAddress: "2001:db8::2", LocalPort: 22}
	second := original
	second.ID, second.Route = "jump", "proxyjump"
	live := make(sshLiveAccessConfigs)
	calls, guards := 0, 0
	guard := func() error { guards++; return nil }
	run := func(_ context.Context, image *parserImage, mode, argument string) ([]byte, error) {
		calls++
		if image != nil || mode != "effective" || argument != original.sshdArgument() {
			t.Fatal("unexpected SSH parser invocation")
		}
		return []byte("port 22\n"), nil
	}
	if err := live.recheck(t.Context(), []accessContext{original}, run, guard); !errors.Is(err, ErrInventoryChanged) || calls != 0 {
		t.Fatal("uncaptured argument reached parser", err)
	}
	if _, err := live.capture(run)(t.Context(), nil, "effective", original.sshdArgument()); err != nil {
		t.Fatal(err)
	}
	changed := original
	changed.LocalPort++
	if err := live.recheck(t.Context(), []accessContext{changed}, run, guard); !errors.Is(err, ErrInventoryChanged) || calls != 1 {
		t.Fatal("unobserved port reached parser", err)
	}
	guards = 0
	if err := live.recheck(t.Context(), []accessContext{original, second}, run, guard); err != nil || calls != 3 || guards != 5 {
		t.Fatal("identical parser arguments lost a route or guard", err, calls, guards)
	}
	different := func(context.Context, *parserImage, string, string) ([]byte, error) {
		return []byte("port 2222\n"), nil
	}
	if _, err := live.capture(different)(t.Context(), nil, "effective", original.sshdArgument()); !errors.Is(err, ErrInventoryChanged) {
		t.Fatal("inconsistent duplicate capture replaced initial observation", err)
	}
	if err := live.recheck(t.Context(), []accessContext{original}, different, guard); !errors.Is(err, ErrInventoryChanged) {
		t.Fatal("changed live output passed recheck", err)
	}
}

func TestSSHReadOnlyAssessmentRechecksAdministratorContexts(t *testing.T) {
	for _, phase := range []string{"activation", "restoration"} {
		t.Run(phase, func(t *testing.T) {
			var x sshIssuanceFixture
			var recovery string
			if phase == "activation" {
				_, x.plan, x.deps, x.journal = activationAssessmentFixture(t, true)
			} else {
				_, x.plan, x.deps, x.journal, recovery = recoveryAssessmentFixture(t, true)
			}
			x.run, x.observe = ownedEndpointParser(x.deps.run), ownedEndpointListener(x.deps.parserDigest)
			read := func(run sshParserRun, observe sshEndpointObserver) (bool, error) {
				if phase == "activation" {
					got, err := assessSSHActivation(t.Context(), x.journal, x.plan.summary.PlanSHA256, x.deps.parserDigest, run, x.deps.checkParser, observe)
					return got == (ActivationAssessment{}), err
				}
				got, err := assessSSHRuntimeRecovery(t.Context(), x.journal, x.plan.summary.PlanSHA256, recovery, x.deps.parserDigest, run, x.deps.checkParser, observe)
				return got == (RecoveryAssessment{}), err
			}
			if len(x.plan.intent.Contexts) == 0 {
				t.Fatal("missing administrator context")
			}
			for i := range x.plan.intent.Contexts {
				if empty, err := read(driftAfterListener(&x, i, 1)); !errors.Is(err, ErrInventoryChanged) || !empty {
					t.Fatal("late context change returned a read-only assessment", err)
				}
			}
			if empty, err := read(x.run, x.observe); err != nil || empty {
				t.Fatal("refusal changed the original history", err)
			}
		})
	}
}
