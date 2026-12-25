//go:build linux && amd64

package response

import (
	"bytes"
	"testing"
	"time"

	"syswarden-core/journal"
)

// Hold a competing lease on the independent store. Neither the published
// files nor the local continuity ledger change during this interruption.
func interruptCustody(t *testing.T, source journal.CustodiedWindow) {
	t.Helper()
	lease, err := source.Custody.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	})
}

func TestIncidentIntentRequiresContinuousCustody(t *testing.T) {
	b := journalBasis(t)
	source := committedSource(t, b)
	q, pins := incidentAttempt(t, b, Block, nil)
	current := func() (IncidentPins, time.Time, error) {
		return pins, time.Unix(q.Inspection.ObservedAt, 0), nil
	}
	b = b.WithCustody(source)
	for boundary, name := range []string{"before admission", "first grant", "final grant"} {
		t.Run(name, func(t *testing.T) {
			dir := privateDir(t, "")
			if boundary == 0 {
				interruptCustody(t, source)
			}
			calls := 0
			r, err := BeginForIncident(dir, q, b, func() (IncidentPins, time.Time, error) {
				calls++
				if calls == boundary {
					interruptCustody(t, source)
				}
				return current()
			})
			entries, readErr := dir.ReadDir(-1)
			if err != ErrApproval || r != (Receipt{}) || calls != boundary || readErr != nil || len(entries) != 0 {
				t.Fatal("lost custody failed to stop intent admission", calls, err, readErr)
			}
		})
	}
	dir := privateDir(t, "")
	r, err := BeginForIncident(dir, q, b, current)
	if err != nil || r.State() != "pending" {
		t.Fatal("current signed incident did not produce a pending intent", err)
	}
	if got, err := Recover(dir, r.plan, r.approvalHash, r.head); err != nil || got != r {
		t.Fatal("pending intent did not survive replay", err)
	}
}

func TestPendingPlaybooksRequireCurrentJournalCustody(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			view, check, at := pendingFixture(t, kind)
			source := committedSource(t, view.Basis)
			basis := view.Basis.WithCustody(source)
			pending := view.Selection.History
			current := func() (PendingInspection, time.Time, error) { return check, at, nil }
			if err := RecheckPendingIncident(view.Directory, pending, view.Request, basis, current); err != nil {
				t.Fatal(err)
			}
			if got, err := ReviewPendingAfterRestart(view.Directory, view.Request, basis, current); err != nil ||
				got.Kind != kind || got.ApprovalUntil != pending.deadline || got.EffectUntil != pending.plan.EffectExpiresAt {
				t.Fatal("lost signed playbook or original deadline", err)
			}
			for _, mode := range []string{"retained", "restart"} {
				t.Run(mode, func(t *testing.T) {
					calls := 0
					interrupt := func() (PendingInspection, time.Time, error) {
						calls++
						if calls == 2 {
							interruptCustody(t, source)
						}
						return current()
					}
					if mode == "restart" {
						got, err := ReviewPendingAfterRestart(view.Directory, view.Request, basis, interrupt)
						requireNoPendingReview(t, got, err)
					} else if err := RecheckPendingIncident(view.Directory, pending, view.Request, basis, interrupt); err != ErrApproval {
						t.Fatal("pending playbook survived loss of custody", err)
					}
					if got, err := Recover(view.Directory, pending.plan, pending.approvalHash, pending.head); calls != 2 || err != nil || got != pending {
						t.Fatal("lost the original intent or missed the final inspection", calls, err)
					}
				})
			}
		})
	}
}

func TestIncidentDisclosureChecksIndependentCustody(t *testing.T) {
	s := senderFixture(t, newOutcomeCase(t, Isolate, Applied, Verified))
	current := func() (IncidentAccess, error) { return s.access, nil }
	view := s.view
	view.Basis = view.Basis.WithCustody(s.source)
	before, err := view.Read(current)
	if err != nil || !bytes.Contains(before, []byte("Sources missing 1 / Contradictions 0 / Degraded true")) {
		t.Fatal("missing original incident explanation", err)
	}
	for boundary, name := range []string{"first grant", "first peer", "last grant", "last peer"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			check := func() {
				calls++
				if calls == boundary+1 {
					interruptCustody(t, s.source)
				}
			}
			r := view
			active := false
			r.Reader, r.Selection.Peer = reviewReader(t, r.Request.Trust.Expected.Identity, func() time.Time {
				if active {
					check()
				}
				return s.at
			})
			active = true
			raw, err := r.Read(func() (IncidentAccess, error) { check(); return current() })
			if err != ErrProjection || raw != nil || calls != boundary+1 {
				t.Fatal("lost custody did not stop the incident review immediately", calls, err)
			}
			after, err := s.view.Read(current)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatal("independent historical review changed", err)
			}
		})
	}
}

func TestOfflineOutcomeRefusesCustodyLossAfterReplay(t *testing.T) {
	s := senderFixture(t, newOutcomeCase(t, Block, Applied, Verified, RollbackStarted, RolledBack))
	basis := s.view.Basis.WithCustody(s.source)
	got, err := s.verifier.VerifyReceivedOutcome(s.view.Directory, s.capsule, basis, s.files, s.current)
	if err != nil || got.History != "rolled_back" || !got.Evidence.Authentic || got.Evidence.Complete {
		t.Fatal("missing authentic redacted outcome", err)
	}
	calls := 0
	got, err = s.verifier.VerifyReceivedOutcome(s.view.Directory, s.capsule, basis, s.files, func() (OutcomePins, time.Time, error) {
		calls++
		if calls == 2 {
			interruptCustody(t, s.source)
		}
		return s.current()
	})
	requireNoOutcome(t, got, err)
	if calls != 2 {
		t.Fatal("missed the final grant")
	}
	s.refuse(t, s.authorize)
	history, err := s.verifier.VerifyReceivedOutcome(s.view.Directory, s.capsule, s.view.Basis, s.files, s.current)
	if err != nil || history.History != "rolled_back" || !history.Evidence.Authentic || history.Evidence.Complete {
		t.Fatal("private redaction unavailable after refusal", err)
	}
}

// Simulate a trusted custody backend refreshing borrowed inputs while
// acquiring its own lease. The response reader must recheck them afterwards.
type custodyRefresh struct {
	journal.RestartCustody
	refresh func()
}

func (c custodyRefresh) Acquire() (journal.RestartLease, error) {
	c.refresh()
	return c.RestartCustody.Acquire()
}

func TestOutcomeExportRechecksFilesAfterCustodyLookup(t *testing.T) {
	for _, change := range []string{"inspection", "approval", "history", "capsule", "publication"} {
		t.Run(change, func(t *testing.T) {
			s := senderFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
			grants, changed := 0, false
			s.source.Custody = custodyRefresh{s.source.Custody, func() {
				if grants != 2 || changed {
					return
				}
				changed = true
				switch change {
				case "inspection":
					s.files[0] = nil
				case "approval":
					s.verifier.Request.ApprovalSignature[0] ^= 1
				case "history":
					replaceWithCopy(t, s.view.Directory, slot(s.verifier.Request.Trust.Expected))
				case "capsule":
					if err := s.capsule.Close(); err != nil {
						t.Fatal(err)
					}
				case "publication":
					replaceWithCopy(t, s.view.Basis.Directory, s.view.Basis.Name)
				}
			}}
			s.refuse(t, func() (OutcomeExportGrant, time.Time, error) {
				grants++
				return s.authorize()
			})
			if !changed {
				t.Fatal("missed the final custody lookup")
			}
		})
	}
}

func TestRestoreReviewRechecksApprovalAfterCustodyLookup(t *testing.T) {
	for _, change := range []string{"signature", "key"} {
		t.Run(change, func(t *testing.T) {
			c := restoreFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
			grants, changed := 0, false
			c.source.Custody = custodyRefresh{c.source.Custody, func() {
				if grants == 2 && !changed {
					changed = true
					if change == "signature" {
						c.signature[0] ^= 1
					} else {
						c.check.Grant.PublicKey[0] ^= 1
					}
				}
			}}
			c.refuseRestore(t, func() (RestoreInspection, time.Time, error) {
				grants++
				return c.currentRestore()
			})
			if !changed {
				t.Fatal("missed the final custody lookup")
			}
		})
	}
}

// A subsequent custody lookup would restore the borrowed input. The first
// change must stop processing before that lookup can hide the substitution.
func TestCustodyStopsBeforeRefresh(t *testing.T) {
	for _, path := range []string{"intent", "peer", "successor", "inspection"} {
		t.Run(path, func(t *testing.T) {
			var undo func()
			restored := false
			watch := func(source journal.CustodiedWindow) journal.CustodiedWindow {
				source.Custody = custodyRefresh{source.Custody, func() {
					if undo != nil {
						restored = true
						undo()
						undo = nil
					}
				}}
				return source
			}
			change := func(data []byte) {
				data[0] ^= 1
				undo = func() { data[0] ^= 1 }
			}
			switch path {
			case "intent":
				b := journalBasis(t)
				q, pins := incidentAttempt(t, b, Block, nil)
				dir := privateDir(t, "")
				got, err := BeginForIncident(dir, q, b.WithCustody(watch(committedSource(t, b))), func() (IncidentPins, time.Time, error) {
					change(q.ApprovalSignature)
					return pins, time.Unix(q.Inspection.ObservedAt, 0), nil
				})
				entries, readErr := dir.ReadDir(-1)
				if err != ErrApproval || got != (Receipt{}) || readErr != nil || len(entries) != 0 {
					t.Fatal("changed approval reached intent creation", err, readErr)
				}
			case "peer":
				s := senderFixture(t, newOutcomeCase(t, Isolate, Applied, Verified))
				v := s.view
				v.Basis = v.Basis.WithCustody(watch(s.source))
				active := false
				v.Reader, v.Selection.Peer = reviewReader(t, v.Request.Trust.Expected.Identity, func() time.Time {
					if active {
						change(v.Request.ApprovalSignature)
					}
					return s.at
				})
				active = true
				if frame, err := v.Read(func() (IncidentAccess, error) { return s.access, nil }); err != ErrProjection || frame != nil {
					t.Fatal("peer refreshed a changed approval", err)
				}
			case "successor":
				c := receivedRollback(t)
				c.view.Basis = c.view.Basis.WithCustody(watch(committedSource(t, c.view.Basis)))
				frame, err := c.view.ReviewRecoveredAppend(c.raw, func() (RecoveredAppendAccess, error) {
					change(c.raw)
					return c.access, nil
				})
				if err != ErrProjection || frame != nil {
					t.Fatal("changed successor reached display", err)
				}
			case "inspection":
				s := senderFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
				s.source = watch(s.source)
				s.refuse(t, func() (OutcomeExportGrant, time.Time, error) {
					first := s.files[0]
					s.files[0] = nil
					undo = func() { s.files[0] = first }
					return s.authorize()
				})
			}
			if restored || undo == nil {
				t.Fatal("missed substitution before custody acquisition")
			}
		})
	}
}

func TestCustodyStopsAfterReplay(t *testing.T) {
	for _, path := range []string{"intent", "pending", "display", "offline"} {
		t.Run(path, func(t *testing.T) {
			s := senderFixture(t, newOutcomeCase(t, Block))
			v := s.view
			// Replay follows the initial custody check and the check after
			// the first grant. The display also checks the first peer.
			replay := 3
			if path == "display" {
				replay++
			}
			acquisitions, grants := 0, 0
			s.source.Custody = custodyRefresh{s.source.Custody, func() {
				acquisitions++
				if acquisitions == replay {
					v.Request.ApprovalSignature[0] ^= 1
				}
			}}
			v.Basis = v.Basis.WithCustody(s.source)
			grant := func() {
				grants++
				if grants == 2 {
					v.Request.ApprovalSignature[0] ^= 1
				}
			}
			switch path {
			case "intent":
				dir := privateDir(t, "")
				got, err := BeginForIncident(dir, v.Request, v.Basis, func() (IncidentPins, time.Time, error) {
					grant()
					return s.pins.IncidentPins, time.Unix(v.Request.Inspection.ObservedAt, 0), nil
				})
				entries, readErr := dir.ReadDir(-1)
				if err != ErrApproval || got != (Receipt{}) || readErr != nil || len(entries) != 0 {
					t.Fatal("replay substitution reached intent creation", err, readErr)
				}
			case "pending":
				got, err := ReviewPendingAfterRestart(v.Directory, v.Request, v.Basis, func() (PendingInspection, time.Time, error) {
					grant()
					check := PendingInspection{IncidentPins: s.pins.IncidentPins, Plan: v.Request.Trust.Expected,
						Inspection: v.Request.Inspection, ApprovalSHA256: s.pins.ApprovalSHA256, HeadSHA256: s.pins.HeadSHA256}
					check.Inspection.ObservedAt = s.at.Unix()
					return check, s.at, nil
				})
				requireNoPendingReview(t, got, err)
			case "display":
				frame, err := v.Read(func() (IncidentAccess, error) { grant(); return s.access, nil })
				if err != ErrProjection || frame != nil {
					t.Fatal("replay substitution reached display", err)
				}
			case "offline":
				got, err := s.verifier.VerifyReceivedIncident(v.Directory, s.capsule, v.Basis, func() (IncidentPins, time.Time, error) {
					grant()
					return s.pins.IncidentPins, s.at, nil
				})
				if err != ErrProjection || got.History != "" || got.Evidence.Authentic || got.Explanation != nil {
					t.Fatal("replay substitution released an offline report", err)
				}
			}
			if acquisitions != replay || grants != 1 {
				t.Fatal("replay substitution reached another lookup", acquisitions, grants)
			}
		})
	}
}

func TestRestoreReviewStopsAtReplaySubstitution(t *testing.T) {
	for _, change := range []string{"signature", "key"} {
		t.Run(change, func(t *testing.T) {
			c := restoreFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
			borrowed := c.signature
			if change == "key" {
				borrowed = c.check.Grant.PublicKey
			}
			acquisitions, grants := 0, 0
			c.source.Custody = custodyRefresh{c.source.Custody, func() {
				acquisitions++
				if acquisitions == 3 { // Signed replay after the first grant check.
					borrowed[0] ^= 1
				}
			}}
			c.refuseRestore(t, func() (RestoreInspection, time.Time, error) {
				grants++
				if grants == 2 {
					borrowed[0] ^= 1
				}
				return c.currentRestore()
			})
			if acquisitions != 3 || grants != 1 {
				t.Fatal("restore substitution reached another lookup", acquisitions, grants)
			}
		})
	}
}
