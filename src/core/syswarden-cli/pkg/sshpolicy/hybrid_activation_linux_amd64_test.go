//go:build linux && amd64

package sshpolicy

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/netip"
	"testing"
	"time"
)

type hybridActivationFixture struct {
	*sshIssuanceFixture
	pins    HybridActivationAccessPins
	receipt []byte
	hops    []HybridAccessHop
}

func newHybridActivationFixture(t *testing.T, jumpKEX string, observed bool) *hybridActivationFixture {
	t.Helper()
	target, jump := hybridFixturePeers(t)
	// A forwarded connection originates at the jump. Model a setting
	// selected by a Match block so the two dumps cannot be interchanged.
	x := accessIssuanceFixtureWithPeers(t, target, jump, func(f *inventoryFixture) {
		policy := f.plan().intent
		policy.Contexts[1].Address = jump.binding.Access.LocalAddress
		policy.Contexts[1].Host = "jump.example"
		f.intent(policy)
	})
	addHybridFixtureOutput(x)
	run := x.run
	x.run = func(ctx context.Context, image *parserImage, mode, access string) ([]byte, error) {
		out, err := run(ctx, image, mode, access)
		if err == nil && mode == "effective" && access == x.plan.intent.Contexts[1].sshdArgument() {
			out = append(out, []byte("maxsessions 2\n")...)
		}
		return out, err
	}
	if observed {
		addSSHForwardObservationFixture(t, x)
	}
	issued, err := x.issue(t.Context(), digestBytes(x.request))
	if err != nil || !issued.IssuanceDurable {
		t.Fatal("activation issuance failed", err)
	}
	x.reopen(t)
	pins := HybridActivationAccessPins{
		HybridAccessPins: HybridAccessPins{PlanSHA256: x.plan.summary.PlanSHA256, EnrollmentSHA256: x.authority.digest,
			RequestSHA256: digestBytes(issued.Request), ChallengeSHA256: digestBytes(issued.Challenge)},
		IssuanceSHA256: issued.IssuanceSHA256, IssuanceImageSHA256: issued.IssuanceImageSHA256,
	}
	request, err := parseSSHAccessRequest(issued.Request, pins.RequestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	receipt, hops := hybridIssuedFixtureReceipt(t, x, request, pins.HybridAccessPins, jumpKEX)
	pins.ReceiptSHA256 = digestBytes(receipt)
	return &hybridActivationFixture{x, pins, receipt, hops}
}

func (x *hybridActivationFixture) review(t *testing.T, mode HybridMode, change func(*sshAccessSession)) ([]HybridHopReview, error) {
	t.Helper()
	open := func(context.Context, string, string) (*sshAccessSession, error) {
		x.reopen(t)
		s := issuanceSession(x.sshIssuanceFixture, x.journal.Close)
		if change != nil {
			change(s)
		}
		return s, nil
	}
	return assessSystemdHybridActivationAccess(t.Context(), mode, x.pins, x.receipt, x.hops, open)
}

func TestHybridActivationPreservesMigrationHistory(t *testing.T) {
	x := newHybridActivationFixture(t, testMLKEM, true)
	reloads, closes := 0, 0
	bind := func() sshRecoveryBind { return runtimeRecoveryBinder(t, x.journal, &reloads, &closes) }
	preview := func() string {
		deps := x.deps
		deps.run = x.run
		return runtimeRecoveryPlan(t, x.journal, x.plan, deps, bind())
	}
	stale := preview()
	before, err := observeSSHRuntimeRecoveryRecords(x.journal)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := x.review(t, HybridRequireKEX, nil)
		if err != nil || len(got) != 3 {
			t.Fatal("current activation refused", err)
		}
		x.reopen(t)
		after, err := observeSSHRuntimeRecoveryRecords(x.journal)
		if err != nil || !maps.Equal(before, after) || preview() != stale || reloads != 0 {
			t.Fatal("review changed the original recovery history", err)
		}
	}
	stored, err := x.record(t, x.pins.IssuanceSHA256, x.receipt)
	if err != nil || !stored.RecordDurable || !stored.RecoveryRequired {
		t.Fatal("original recorder failed after review", err)
	}
	if got, err := x.review(t, HybridObserve, nil); err == nil || got != nil {
		t.Fatal("occupied receipt slot accepted")
	}
	x.reopen(t)
	after, err := observeSSHRuntimeRecoveryRecords(x.journal)
	if err != nil || after[sshAccessEvidenceName] == "" {
		t.Fatal("fresh evidence unavailable for recovery", err)
	}
	if len(after) != len(before)+1 || !preservesActivationRecords(before, after) {
		t.Fatal("recording replaced activation history")
	}
	restore := func(approval string, ops sshPublicationOps) (sshRuntimeRecoveryResult, error) {
		return recoverSSHActivatedConfiguration(t.Context(), x.journal, x.pins.PlanSHA256, x.deps.parserDigest,
			approval, x.run, x.deps.checkParser, bind(), ops)
	}
	if result, err := restore(stale, sshPublicationDefaults()); err == nil || result.IntentDurable || reloads != 0 {
		t.Fatal("a recovery preview from before recording was reused")
	}
	approved := preview()
	// Lose the first exchange acknowledgement. Reopen the private journal
	// and resume the exact inverse without repeating the exchange.
	ops := sshPublicationDefaults()
	rename := ops.rename
	interruption := errors.New("fixture interruption")
	ops.rename = func(a int, b string, c int, d string, flags uint) error {
		if err := rename(a, b, c, d, flags); err != nil {
			return err
		}
		return interruption
	}
	if result, err := restore(approved, ops); !errors.Is(err, interruption) || !result.IntentDurable || reloads != 0 {
		t.Fatal("interruption did not preserve the separate recovery intent", err)
	}
	x.reopen(t)
	result, err := restore(approved, sshPublicationDefaults())
	if err != nil || !result.ConfigurationRestored || !result.RecoveryRequired || !result.RequestReturned || reloads != 1 {
		t.Fatal("approved recovery could not resume after review and recording", err)
	}
	x.reopen(t)
	restored, err := observeSSHRuntimeRecoveryRecords(x.journal)
	if err != nil || !preservesActivationRecords(after, restored) {
		t.Fatal("restoration changed protected activation evidence", err)
	}
	if _, err := restore(approved, sshPublicationDefaults()); err == nil || reloads != 1 {
		t.Fatal("completed restoring reload replayed")
	}
}

func preservesActivationRecords(original, current map[string]string) bool {
	for name, digest := range original {
		if current[name] != digest {
			return false
		}
	}
	return true
}

func TestHybridActivationRequiresCurrentAdministratorContexts(t *testing.T) {
	x := newHybridActivationFixture(t, testClassical, true)
	direct, forwarded := x.hops[0].ServerConfig, x.hops[2].ServerConfig
	x.hops[0].ServerConfig, x.hops[2].ServerConfig = forwarded, direct
	if got, err := x.review(t, HybridObserve, nil); !errors.Is(err, ErrHybridEvidence) || got != nil {
		t.Fatal("interchanged Match settings accepted", err)
	}
	x.hops[0].ServerConfig, x.hops[2].ServerConfig = direct, forwarded
	for _, index := range []int{0, 2} {
		original := x.hops[index].ServerConfig
		x.hops[index].ServerConfig = bytes.Replace(original, []byte("allowtcpforwarding no"), []byte("allowtcpforwarding yes"), 1)
		if got, err := x.review(t, HybridRequireKEX, nil); !errors.Is(err, ErrHybridEvidence) || got != nil {
			t.Fatal("different administrator settings were hidden by a policy refusal", err)
		}
		x.hops[index].ServerConfig = original
	}
	if got, err := x.review(t, HybridObserve, nil); err != nil || len(got) != 3 {
		t.Fatal("unchanged administrator settings refused", err)
	}
}

func TestHybridActivationBindsEveryObservedHop(t *testing.T) {
	x := newHybridActivationFixture(t, testClassical, true)
	got, err := x.review(t, HybridRequireKEX, nil)
	if err != ErrHybridKEXPolicy || len(got) != 3 || got[1].KEX != KEXClassical {
		t.Fatal("classical jump did not block a required review", err)
	}
	got, err = x.review(t, HybridPreferKEX, nil)
	if err != nil || len(got) != 3 || got[1].KEX != KEXClassicalFallback || got[2].KEX != KEXHybrid ||
		got[2].ServerAuthentication != HybridAuthClassical || got[2].ClientAuthentication != HybridAuthClassical {
		t.Fatal("preference review conflated fallback and authentication", err)
	}
	if string(hybridFixtureWire(t, x.pins)) != "{}" {
		t.Fatal("private activation pins became exportable")
	}
	if got, err := AssessSystemdHybridActivationAccess(t.Context(), HybridDisabled, HybridActivationAccessPins{}, nil, nil); got != nil || err != nil {
		t.Fatal("disabled review required protected resources")
	}
	for _, field := range []*string{&x.pins.RecoverySHA256, &x.pins.RequestSHA256, &x.pins.ChallengeSHA256, &x.pins.ReceiptSHA256,
		&x.pins.IssuanceSHA256, &x.pins.IssuanceImageSHA256} {
		original := *field
		*field = digestBytes([]byte("other approval"))
		if got, err := x.review(t, HybridObserve, nil); !errors.Is(err, ErrHybridEvidence) || got != nil {
			t.Fatal("incorrect or cross-purpose approval accepted", err)
		}
		*field = original
	}
	legacy := newHybridActivationFixture(t, testMLKEM, false)
	if got, err := legacy.review(t, HybridObserve, nil); !errors.Is(err, ErrHybridEvidence) || got != nil {
		t.Fatal("legacy exchange without reload observation accepted", err)
	}
}

func TestHybridActivationSuppressesLateDiagnostics(t *testing.T) {
	for _, cause := range []string{"observation", "issuance", "enrollment", "listeners", "expired", "close"} {
		t.Run(cause, func(t *testing.T) {
			x := newHybridActivationFixture(t, testClassical, true)
			checks := 0
			got, err := x.review(t, HybridRequireKEX, func(s *sshAccessSession) {
				if cause == "close" {
					closeSession := s.close
					s.close = func() error { return errors.Join(closeSession(), ErrInventoryChanged) }
				}
				observe := s.observe
				s.observe = func(ctx context.Context, expected []netip.AddrPort, guard func() error) (ListenerSummary, error) {
					result, err := observe(ctx, expected, guard)
					checks++
					// The guarded receipt checks endpoints before invoking the
					// reviewer. The next sample follows the hop comparison.
					if checks == 3 {
						switch cause {
						case "observation":
							replaceRestoredFixtureRecord(t, x.f, sshJournalDirectory+"/"+sshActivationObservationName)
						case "issuance":
							replaceRestoredFixtureRecord(t, x.f, sshJournalDirectory+"/"+sshAccessIssuanceName)
						case "enrollment":
							replaceRestoredFixtureRecord(t, x.f, sshAccessAuthorityPath)
						case "listeners":
							result.SocketsSHA256 = digestBytes([]byte("different sockets"))
						case "expired":
							x.now = x.now.Add(time.Minute)
						}
					}
					return result, err
				}
			})
			if checks < 3 || got != nil || err == nil || errors.Is(err, ErrHybridKEXPolicy) {
				t.Fatal("late failure returned policy diagnostics", checks, err)
			}
		})
	}
}

func TestHybridActivationRejectsInitialClockRollback(t *testing.T) {
	x := newHybridActivationFixture(t, testClassical, true)
	// Both readings fit the challenge. The enrollment clock remains steady.
	// Even a subsecond reversal must suppress diagnostics and recording.
	calls := 0
	clock := func() time.Time {
		calls++
		if calls == 1 {
			return x.now.Add(time.Nanosecond)
		}
		return x.now
	}
	got, err := x.review(t, HybridRequireKEX, func(s *sshAccessSession) { s.clock = clock })
	if !errors.Is(err, ErrInventoryChanged) || got != nil || errors.Is(err, ErrHybridKEXPolicy) {
		t.Fatal("review reset its clock after reading the issuance", err)
	}
	x.reopen(t)
	calls = 0
	stored, err := recordSSHAuthorizedAccessEvidence(t.Context(), x.journal, x.plan.summary.PlanSHA256, x.deps.parserDigest,
		x.run, x.deps.checkParser, x.observe, x.authority, x.pins.IssuanceSHA256, x.pins.IssuanceImageSHA256, x.receipt, clock)
	if !errors.Is(err, ErrInventoryChanged) || stored.RecordDurable || stored.RecoveryRequired {
		t.Fatal("recorder accepted a clock rollback", err)
	}
	if got, err := x.review(t, HybridObserve, nil); err != nil || len(got) != 3 {
		t.Fatal("refusal changed the protected receipt slot", err)
	}
}

func TestHybridActivationCancellationDuringClose(t *testing.T) {
	x := newHybridActivationFixture(t, testClassical, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	open := func(context.Context, string, string) (*sshAccessSession, error) {
		return issuanceSession(x.sshIssuanceFixture, func() error {
			cancel()
			return x.journal.Close()
		}), nil
	}
	got, err := assessSystemdHybridActivationAccess(ctx, HybridRequireKEX, x.pins, x.receipt, x.hops, open)
	if got != nil || !errors.Is(err, context.Canceled) || errors.Is(err, ErrHybridKEXPolicy) {
		t.Fatal("cancelled review released diagnostics", err)
	}
}
