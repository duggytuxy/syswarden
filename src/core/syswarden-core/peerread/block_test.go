package peerread

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestRecordedBlockPageRechecksSelectedPeer(t *testing.T) {
	checkRecordedBlock(t, 2, (*Reader).ReadBlockPage)
}

func TestRecordedBlockHandoffRequiresFullSecond(t *testing.T) {
	checkRecordedBlock(t, 2, (*Reader).ReadBlockPage, "one second", "short grant", "late grant", "late observation")
}

func TestRecordedBlockBoundsPrivateLookup(t *testing.T) {
	checkRecordedBlock(t, 2, (*Reader).ReadBlockPage,
		"current", "store timeout", "grant timeout", "row timeout", "parent timeout", "canceled")
}

func TestRecordedBlockLimitsElapsedHandoffTime(t *testing.T) {
	// The disclosure lasts 30 seconds. Stall the trusted clock either
	// from the beginning or after a later reading shortens the budget.
	for _, spec := range []struct {
		name           string
		before, during time.Duration
		staged         bool
	}{
		{"elapsed boundary", 15 * time.Second, 14 * time.Second, true},
		{"elapsed before staging", 29*time.Second + time.Nanosecond, 0, false},
		{"elapsed during staging", 15 * time.Second, 14*time.Second + time.Nanosecond, true},
		// The second trusted reading leaves only two seconds. A stalled
		// third reading cannot return time already spent on staging.
		{"elapsed after advance boundary", 0, time.Second, true},
		{"elapsed after advance overrun", 0, time.Second + time.Nanosecond, true},
	} {
		checkRecordedBlock(t, 3, func(r *Reader, ctx context.Context, row Row, raw []byte, current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
			checks, staged := 0, false
			page, err := r.readBlock(ctx, row, raw, func() (BlockAccess, error) {
				checks++
				if checks == 2 {
					time.Sleep(spec.before)
				}
				return current()
			}, resolve, func(v5.BlockDelivery) error {
				staged = true
				time.Sleep(spec.during)
				return nil
			})
			if staged != spec.staged {
				t.Error("unexpected private staging", spec.name)
			}
			return page, err
		}, spec.name)
	}
}

func TestRecordedBlockCountsTimeSinceRefresh(t *testing.T) {
	// Keep the trusted review clock fixed and vary elapsed process time
	// before starting the private read and inside its first access check.
	for _, spec := range []struct {
		name         string
		idle, access time.Duration
		staged       bool
	}{
		{"elapsed idle boundary", 28 * time.Second, time.Second, true},
		{"elapsed idle overrun", 29*time.Second + time.Nanosecond, 0, false},
		{"elapsed access overrun", 28 * time.Second, time.Second + time.Nanosecond, false},
		{"elapsed idle timeout", 28 * time.Second, 500 * time.Millisecond, false},
		{"elapsed evidence overrun", 4*time.Second + time.Nanosecond, 0, false},
	} {
		checkRecordedBlock(t, 3, func(r *Reader, ctx context.Context, row Row, raw []byte, current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
			time.Sleep(spec.idle)
			calls, staged := 0, false
			page, err := r.readBlock(ctx, row, raw, func() (BlockAccess, error) {
				calls++
				if calls == 1 {
					time.Sleep(spec.access)
				}
				a, err := current()
				if spec.name == "elapsed evidence overrun" {
					// The measurement is already twelve seconds old at refresh.
					a.Disclosure.Selection.MaxAge = 17 * time.Second
				}
				return a, err
			}, resolve, func(v5.BlockDelivery) error {
				staged = true
				return nil
			})
			if staged != spec.staged {
				t.Error("unexpected private staging", spec.name)
			}
			return page, err
		}, spec.name)
	}
}

func TestRecordedBlockIsolatesStalledResolvers(t *testing.T) {
	checkRecordedBlock(t, 2, func(r *Reader, ctx context.Context, row Row, raw []byte, current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
		release := make(chan struct{})
		var saved v5.BlockRecords
		stalled := func(bound context.Context, pins v5.BlockPins) (v5.BlockRecords, error) {
			records, err := resolve(bound, pins)
			saved = records
			<-release
			return records, err
		}
		noStage := func(v5.BlockDelivery) error {
			t.Error("staged a timed out review")
			return ErrAuthority
		}
		noLookup := func(context.Context, v5.BlockPins) (v5.BlockRecords, error) {
			t.Error("duplicated a blocked lookup")
			return v5.BlockRecords{}, ErrAuthority
		}
		start := time.Now()
		page, err := r.readBlock(ctx, row, raw, current, stalled, noStage)
		if err != ErrAuthority || page != nil || time.Since(start) != r.timeout || ctx.Err() != nil {
			t.Error("private timeout failed to isolate the reader")
		}
		if retry, err := r.readBlock(ctx, row, raw, current, noLookup, noStage); err != ErrAuthority || retry != nil {
			t.Error("late resolver released a page")
		}
		close(release)
		synctest.Wait()
		// A new authorization can use the slot only after the store exits.
		next, nextErr := r.ReadBlockPage(ctx, row, raw, current, func(context.Context, v5.BlockPins) (v5.BlockRecords, error) {
			return saved, nil
		})
		if nextErr != nil || len(next) == 0 {
			t.Error("lookup slot never recovered")
		}
		return page, err
	}, "stalled resolver")

	synctest.Test(t, func(t *testing.T) {
		f := setup(t, MaxParallel+1)
		r := f.reader(t)
		release := make(chan struct{})
		started := make(chan struct{}, MaxParallel+1)
		for i, peer := range f.auth.Peers {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			_, err := r.resolveBlock(ctx, peer.Member.Identity, v5.BlockPins{}, func(context.Context, v5.BlockPins) (v5.BlockRecords, error) {
				started <- struct{}{}
				<-release
				return v5.BlockRecords{}, nil
			})
			if err != ErrAuthority || len(started) != min(i+1, MaxParallel) {
				t.Error("unbounded private store calls")
			}
			cancel()
		}
		// The separate inventory pool still refreshes healthy peers.
		for _, row := range read(t, r, MaxParallel+1) {
			if row.entry.ReportState != v5.Present {
				t.Error("inventory starved by private lookups")
			}
		}
		close(release)
		synctest.Wait()
		if len(r.resolving) != 0 {
			t.Error("leaked private slots")
		}
	})
}

func TestRecordedBlockEnforcesAttemptDeadline(t *testing.T) {
	checkRecordedBlock(t, 2, (*Reader).ReadBlockPage, "attempt conflict", "attempt timeout",
		"attempt crossed", "attempt bounded", "attempt elapsed", "new measurement")
}

func TestRecordedBlockRechecksOutcomeTimeAccess(t *testing.T) {
	checkRecordedBlock(t, 2, (*Reader).ReadBlockPage, "outcome time", "missing comparison", "withdrawn time")
}

func TestRecordedBlockRequiresObservationWithinChallenge(t *testing.T) {
	checkRecordedBlock(t, 2, (*Reader).ReadBlockPage,
		"current", "at challenge", "before challenge", "after collection", "missing observation", "stale observation")
}

func TestRecordedBlockReauthorizesBeforeAndAfterStaging(t *testing.T) {
	checkRecordedBlock(t, 2, func(r *Reader, ctx context.Context, row Row, raw []byte, current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
		staged := false
		page, err := r.readBlock(ctx, row, raw, current, resolve, func(v5.BlockDelivery) error {
			staged = true
			return nil
		})
		if staged {
			t.Fatal("staged private data after access or evidence changed during lookup")
		}
		return page, err
	}, "revoked", "replaced", "withdrawn", "late observation", "late grant")

	checkRecordedBlock(t, 2, func(r *Reader, ctx context.Context, row Row, raw []byte, current func() (BlockAccess, error), resolve func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error) {
		staged, rechecked := false, false
		page, err := r.readBlock(ctx, row, raw, func() (BlockAccess, error) {
			a, err := current()
			if staged {
				rechecked = true
				a.Disclosure.ReadControl = false
			}
			return a, err
		}, resolve, func(v5.BlockDelivery) error {
			staged = true
			return nil
		})
		if !staged || !rechecked {
			t.Fatal("missing check after staging")
		}
		return page, err
	}, "revoked during staging")
}

func checkRecordedBlock(t *testing.T, successfulChecks int, deliver func(*Reader, context.Context, Row, []byte, func() (BlockAccess, error), func(context.Context, v5.BlockPins) (v5.BlockRecords, error)) ([]byte, error), scenarios ...string) {
	t.Helper()
	load := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return bytes.TrimSuffix(b, []byte("\n"))
	}
	parent, want := load(os.ReadFile("../../../../testdata/contracts/v5-block-investigation.json")), load(os.ReadFile("../../../../testdata/contracts/v5-block-page.json"))
	rec, sel := blockFixture(t, load)
	a, pins := rec.Outcome, sel.Pins
	if len(scenarios) == 0 {
		scenarios = []string{"current", "withdrawn", "expired", "clock", "replaced", "canceled", "report", "history", "permission", "revoked", "record", "disconnected", "unrecorded"}
	}
	for _, test := range scenarios {
		timed := strings.HasSuffix(test, " timeout") || test == "stalled resolver" || test == "one second" || strings.HasPrefix(test, "elapsed ")
		run := func(t *testing.T) {
			f := setup(t, 1)
			f.now = time.Unix(1767225620, 0).UTC()
			f.auth.Trust.ValidFrom, f.auth.Trust.ValidUntil = f.now.Add(-time.Hour), f.now.Add(time.Hour)
			f.auth.Trust.Expected = v5.NodeRegistryContinuityContext{}
			f.auth.Peers[0].Member.Identity = a.Identity
			f.registry(t, []v5.NodeAdmissionMember{{Identity: a.Identity, Status: "active"}})
			f.report(t, 0, 1, f.now.Add(-8*time.Second))
			snapshot, err := v5.DecodeNodeSnapshot(f.reports[a.Identity].Document)
			if err != nil {
				t.Fatal(err)
			}
			snapshot.ObservedAt.Value = snapshot.CollectedAt
			switch test {
			case "at challenge":
				snapshot.ObservedAt.Value = f.auth.Peers[0].IssuedAt.Format(time.RFC3339Nano)
			case "before challenge":
				snapshot.ObservedAt.Value = f.auth.Peers[0].IssuedAt.Add(-time.Nanosecond).Format(time.RFC3339Nano)
			case "after collection":
				snapshot.ObservedAt.Value = f.now.Add(-8*time.Second + time.Nanosecond).Format(time.RFC3339Nano)
			case "missing observation":
				snapshot.ObservedAt = v5.Field{State: v5.Missing}
			case "stale observation":
				snapshot.ObservedAt.State = v5.Stale
			}
			snapshot.ClockQuality.Value = "synchronized"
			snapshot.ValidUntil = f.now.Add(50 * time.Second).Format(time.RFC3339)
			if test == "row timeout" {
				snapshot.ValidUntil = f.now.Add(3*time.Second + time.Nanosecond).Format(time.RFC3339Nano)
			}
			f.signSnapshot(t, 0, snapshot)
			if test == "disconnected" {
				delete(f.reports, a.Identity)
			}
			store := replayTestStore(t)
			timeout := time.Second
			if test == "grant timeout" || test == "row timeout" || test == "attempt timeout" || test == "elapsed idle timeout" {
				timeout = MaxRefresh
			}
			reader, err := NewRecorded(f.current, f.clock, f.fetch, timeout, store.custody(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if test == "unrecorded" {
				reader = f.reader(t)
			}
			row := read(t, reader, 1)[0]
			input := parent
			if test == "row timeout" {
				input = bytes.Replace(parent, []byte(`"Until":1767225670`), []byte(`"Until":1767225623`), 1)
			}
			if test == "history" {
				input = bytes.Replace(parent, []byte(`"History":"verified"`), []byte(`"History":"unknown"`), 1)
			}
			switch test {
			case "attempt timeout", "attempt crossed", "attempt bounded":
				input = bytes.Replace(parent, []byte(`"EffectUntil":1767225720`), []byte(`"EffectUntil":1767225622`), 1)
			case "attempt elapsed":
				input = bytes.Replace(parent, []byte(`"EffectUntil":1767225720`), []byte(`"EffectUntil":1767225620`), 1)
			case "new measurement":
				input = bytes.Replace(parent, []byte(`"EffectUntil":1767225720`), []byte(`"EffectUntil":1767225608`), 1)
			}
			g := BlockAccess{PeerRevision: f.auth.Trust.Revision, Report: f.auth.Peers[0].Member.Selection, Disclosure: v5.BlockDisclosure{
				Scope: strings.Repeat("a", 64), Revision: 7, InvestigationSHA256: sha256.Sum256(input), Selection: sel, ReadAddress: true, ReadControl: true, ReadReason: true,
				ValidFrom: f.now, ValidUntil: f.now.Add(30 * time.Second)}}
			switch test {
			case "outcome time", "missing comparison", "withdrawn time":
				g.Disclosure.ReadOutcomeTime = true
				g.Disclosure.CompareExpiry = test != "missing comparison"
			case "attempt conflict":
				g.Disclosure.Selection.AttemptUntil = f.now.Unix() + 1
			case "grant timeout":
				g.Disclosure.ValidUntil = f.now.Add(2*time.Second + time.Nanosecond)
			case "short grant":
				g.Disclosure.ValidUntil = f.now.Add(1900 * time.Millisecond)
				f.now = f.now.Add(time.Nanosecond)
			case "late observation":
				g.Disclosure.Selection.MaxAge = 17 * time.Second
			}
			if test == "report" {
				g.Report.SnapshotID = "other"
			}
			if test == "permission" {
				g.Disclosure.ReadReason = false
			}
			type callerKey struct{}
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), callerKey{}, true))
			defer cancel()
			if test == "parent timeout" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 500*time.Millisecond)
				defer stop()
			}
			var lookup context.Context
			calls, reads := 0, 0
			got, err := deliver(reader, ctx, row, input, func() (BlockAccess, error) {
				calls++
				if test == "revoked" && calls == 2 {
					g.Disclosure.ReadAddress = false
				}
				if test == "withdrawn time" && calls == 2 {
					g.Disclosure.ReadOutcomeTime = false
				}
				return g, nil
			}, func(bound context.Context, p v5.BlockPins) (v5.BlockRecords, error) {
				reads++
				lookup = bound
				deadline, ok := bound.Deadline()
				if p != pins || bound.Value(callerKey{}) != true || !ok || time.Until(deadline) > timeout {
					t.Error("unexpected lookup")
					return v5.BlockRecords{}, ErrAuthority
				}
				copy := rec
				switch test {
				case "attempt crossed":
					f.now = f.now.Add(2 * time.Second)
				case "store timeout", "grant timeout", "row timeout", "parent timeout", "attempt timeout", "elapsed idle timeout":
					want := map[string]time.Duration{
						"attempt timeout":      2 * time.Second,
						"elapsed idle timeout": 1500 * time.Millisecond,
						"store timeout":        time.Second, "grant timeout": 2 * time.Second,
						"row timeout": 3 * time.Second, "parent timeout": 500 * time.Millisecond,
					}
					if time.Until(deadline) != want[test] {
						t.Error("wrong private lookup budget")
					}
					// Even a valid result returned after cancellation must be
					// discarded while the trusted review clock stands still.
					<-bound.Done()
					if bound.Err() != context.DeadlineExceeded || (ctx.Err() != nil) != (test == "parent timeout") {
						t.Error("wrong cancellation scope")
					}
				case "withdrawn":
					store.head[0] ^= 1
				case "expired":
					f.now = g.Disclosure.ValidUntil
				case "elapsed after advance boundary", "elapsed after advance overrun":
					f.now = g.Disclosure.ValidUntil.Add(-2 * time.Second)
				case "one second":
					f.now = g.Disclosure.ValidUntil.Add(-time.Second)
				case "late grant":
					f.now = g.Disclosure.ValidUntil.Add(-time.Second + time.Nanosecond)
				case "late observation":
					f.now = f.now.Add(4*time.Second + time.Nanosecond)
				case "clock":
					f.now = f.now.Add(-time.Nanosecond)
				case "replaced":
					f.report(t, 0, 2, f.now)
				case "canceled":
					cancel()
				case "record":
					copy.Control.ObserverID = "other"
				}
				return copy, nil
			})
			// A private store can finish after the caller stops waiting.
			// Let its cancellation checks finish before reading test state.
			if timed {
				synctest.Wait()
			}
			if lookup != nil && lookup.Err() == nil {
				t.Fatal("lookup context outlived record acquisition")
			}
			if test == "attempt bounded" || test == "new measurement" {
				expected := []byte(`"Until":1767225622`)
				if test == "new measurement" {
					expected = []byte(`"Until":1767225650`)
				}
				if err != nil || calls != successfulChecks || reads != 1 || !bytes.Contains(got, input) ||
					bytes.Count(got, expected) != 2 || !bytes.Contains(got, []byte(`"State":"effective"`)) {
					t.Fatal("wrong deadline in page or detail", err)
				}
				return
			}
			if test == "current" || test == "one second" || test == "at challenge" || test == "elapsed boundary" ||
				test == "elapsed after advance boundary" || test == "elapsed idle boundary" || test == "outcome time" {
				expected := want
				if test == "outcome time" {
					expected = load(os.ReadFile("../../../../testdata/contracts/v5-block-timing.json"))
				}
				if err != nil || calls != successfulChecks || reads != 1 || !bytes.Equal(got, expected) {
					t.Fatalf("paired projection %d %d %v %s", calls, reads, err, got)
				}
				return
			}
			if err == nil || got != nil {
				t.Fatal("unapproved page delivered")
			}
			switch test {
			case "before challenge", "after collection", "missing observation", "stale observation":
				if row.entry.ReportState != v5.Present || reads != 0 {
					t.Fatal("expected current inventory and no private lookup")
				}
			case "attempt conflict", "short grant", "report", "history", "permission", "disconnected", "unrecorded", "missing comparison",
				"elapsed idle overrun", "elapsed access overrun":
				if reads != 0 {
					t.Fatal("premature lookup")
				}
			default:
				if reads != 1 {
					t.Fatal("did not exercise recheck")
				}
			}
		}
		t.Run(test, func(t *testing.T) {
			if timed {
				synctest.Test(t, run)
			} else {
				run(t)
			}
		})
	}
}

func blockFixture(t *testing.T, load func([]byte, error) []byte) (v5.BlockRecords, v5.BlockSelection) {
	t.Helper()
	e, err := v5.DecodeEvent(load(os.ReadFile("../contracts/v5/testdata/native-ip.json")))
	if err != nil {
		t.Fatal(err)
	}
	d, err := v5.DecodePolicyDecision(load(os.ReadFile("../contracts/v5/testdata/decision-block.json")))
	if err != nil {
		t.Fatal(err)
	}
	a, err := v5.DecodeActionOutcome(load(os.ReadFile("../contracts/v5/testdata/action-verified.json")))
	if err != nil {
		t.Fatal(err)
	}
	c, err := v5.DecodeControlSnapshot(load(os.ReadFile("../contracts/v5/testdata/control-effective.json")))
	if err != nil {
		t.Fatal(err)
	}
	e.ActionRef = v5.Field{State: v5.Present, Value: a.ActionID}
	e.ControlRef = v5.Field{State: v5.Present, Value: c.Scope.ControlID}
	e.PolicyRef = d.PolicyRef
	c.ActionRef = v5.Field{State: v5.Present, Value: a.OutcomeID}
	d.Input.EventSHA256, err = v5.DecisionEventSHA256(e)
	if err != nil {
		t.Fatal(err)
	}
	a.RecordedAt = "2026-01-01T00:00:03Z"
	a.ClockQuality, d.ClockQuality = "synchronized", "synchronized"
	rec := v5.BlockRecords{Event: e, Decision: d, Outcome: a, Control: c}
	pins, err := rec.Pins()
	if err != nil {
		t.Fatal(err)
	}
	sel := v5.BlockSelection{Pins: pins, Address: e.Subject.Address.Value, PolicyRef: d.PolicyRef.Value, PolicySHA256: d.PolicySHA256.Value,
		ObserverID: c.ObserverID, MaxAge: time.Minute, Attempt: v5.ActionReadContext{ExpectedIdentity: a.Identity, ExpectedScope: a.Scope, ActionID: a.ActionID, AttemptID: a.AttemptID, PlanRef: a.PlanRef, PlanSHA256: a.PlanSHA256}}
	return rec, sel
}
