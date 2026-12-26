//go:build linux && amd64

package response

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/journal"
	"syswarden-core/peerread"
)

func expiryFixture(t *testing.T, kind, measured string, delay int64) *outcomeSender {
	t.Helper()
	c := newOutcomeCase(t, kind, Applied, Verified)
	r := c.view.Selection.History
	check := outcomeInspection(r, Expired, c.pins.UnrelatedSHA256)
	check.At += delay
	switch measured {
	case "original_state":
		check.StateSHA256 = r.plan.BeforeSHA256
	case "effect_present":
	default:
		t.Fatal("invalid fixture state")
	}
	o, data, err := r.PrepareExpiry(c.pins.UnrelatedSHA256, check)
	if err != nil || len(data) == 0 || fingerprint(data) != o.EvidenceSHA256 || o.StateSHA256 != check.StateSHA256 {
		t.Fatal("expiry observation lost its measurement", err)
	}
	c.files = append(c.files, receivedFixture(t, data))
	c.pins.InspectionSHA256[2] = fingerprint(data)
	c.timeline = append(c.timeline, OutcomeStep{Event: Expired, At: check.At})
	next, err := Record(c.view.Directory, r, o)
	if err != nil {
		t.Fatal(err)
	}
	c.checkpoint(t, c.view.Directory, c.view.Request, next)
	return senderFixture(t, c)
}

func (s *outcomeSender) expiryReport() (ExpiryReview, error) {
	return s.verifier.VerifyReceivedExpiry(s.view.Directory, s.capsule, s.view.Basis, s.files, s.source, s.current)
}

func (s *outcomeSender) expiryDisplay() ([]byte, error) {
	return s.view.ReadExpiry(s.source, s.files, func() (IncidentAccess, OutcomePins, error) {
		return s.access, s.pins, nil
	})
}

func requireNoExpiry(t *testing.T, report ExpiryReview, err error) {
	t.Helper()
	if err != ErrProjection || !reflect.DeepEqual(report, ExpiryReview{}) {
		t.Fatal("refusal exposed an expiry assessment", err)
	}
}

func TestExpiryPreservesIncidentExplanation(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, state := range []string{"original_state", "effect_present"} {
			t.Run(kind+"/"+state, func(t *testing.T) {
				s := expiryFixture(t, kind, state, 0)
				expected, err := s.view.Read(func() (IncidentAccess, error) { return s.access, nil })
				if err != nil {
					t.Fatal(err)
				}
				s.view.Selection.History = Receipt{}
				got, err := s.expiryDisplay()
				var frame IncidentFrame
				if err != nil || !bytes.Equal(expected, got) || json.Unmarshal(got, &frame) != nil || len(frame.Lines) != 9 ||
					frame.Lines[5] != "Sources missing 1 / Contradictions 0 / Degraded true" ||
					frame.Lines[7] != "History expired / Observation redacted / Rollback not_applicable" || bytes.Contains(got, []byte(state)) {
					t.Fatal("expired history changed the authorized explanation or disclosed the measurement", err)
				}
				report, err := s.expiryReport()
				if err != nil || !slices.Equal(report.Explanation, frame.Lines[:6]) || report.ObservedState != state {
					t.Fatal("offline explanation disagrees with incident review", err)
				}
				s.view.Basis.RequiredNativeSources = s.view.Basis.RequiredNativeSources[:1]
				got, err = s.expiryDisplay()
				requireNoStatus(t, got, err)
				report, err = s.expiryReport()
				requireNoExpiry(t, report, err)
			})
		}
	}
}

func TestExpiryReplaysOriginalDeadlineAfterRestart(t *testing.T) {
	for _, kind := range []string{Block, Isolate} {
		for _, state := range []string{"original_state", "effect_present"} {
			t.Run(kind+"/"+state, func(t *testing.T) {
				const delay = 37
				s := expiryFixture(t, kind, state, delay)
				before := s.view.Selection.History
				s.view.Directory = privateDir(t, s.view.Directory.Name())
				s.view.Selection, s.view.Reader = Selection{}, nil
				report, err := s.expiryReport()
				if err != nil || report.History != "expired" || report.ObservedState != state || report.Kind != kind ||
					!slices.Equal(report.Timeline, s.timeline) || report.EffectUntil != before.plan.EffectExpiresAt ||
					report.Timeline[3].At != report.EffectUntil+delay || !report.Evidence.ApprovalExpired || !report.Evidence.EffectExpired ||
					!report.Evidence.Authentic || report.Evidence.Complete || report.Evidence.Observation != capsule.Redacted ||
					report.Evidence.RollbackResult != capsule.NotApplicable {
					t.Fatal("expiry assessment changed a deadline or inferred rollback", err)
				}
				outcome, err := s.verifier.VerifyReceivedOutcome(s.view.Directory, s.capsule, s.view.Basis, s.files, s.current)
				requireNoOutcome(t, outcome, err)
				s.refuse(t, s.authorize)
				got, err := Recover(s.view.Directory, before.plan, before.approvalHash, before.head)
				if err != nil || got != before {
					t.Fatal("review changed the acknowledged history", err)
				}
				check := outcomeInspection(got, RollbackStarted, s.pins.UnrelatedSHA256)
				_, _, err = got.PrepareOutcome(s.pins.UnrelatedSHA256, check)
				if state == "original_state" && err != ErrTransition || state == "effect_present" && err != nil {
					t.Fatal("rollback preparation ignored measured state", err)
				}
			})
		}
	}
}

func TestExpiryRequiresOwnedNetworkInspection(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			c := newOutcomeCase(t, kind, Applied, Verified)
			r, baseline := c.view.Selection.History, c.pins.UnrelatedSHA256
			check := outcomeInspection(r, Expired, baseline)
			check.StateSHA256 = r.plan.BeforeSHA256
			reject := func(t *testing.T, r Receipt, check OutcomeInspection) {
				t.Helper()
				if o, raw, err := r.PrepareExpiry(baseline, check); err != ErrTransition || o != (Observation{}) || raw != nil {
					t.Fatal("accepted invalid expiry inspection", err)
				}
			}
			if kind == Quarantine {
				check.At = r.at + 1
				reject(t, r, check)
				return
			}
			if _, _, err := r.PrepareOutcome(baseline, check); err != ErrTransition {
				t.Fatal("substituted the original state in a rollback history")
			}
			review := r
			review.reviewOnly = true
			reject(t, review, check)
			for name, change := range map[string]func(*OutcomeInspection){
				"premature":     func(i *OutcomeInspection) { i.At-- },
				"rollback":      func(i *OutcomeInspection) { i.Event = RollbackStarted },
				"epoch":         func(i *OutcomeInspection) { i.Identity.Epoch = "replacement" },
				"target":        func(i *OutcomeInspection) { i.Scope.TargetRef = "replacement" },
				"owner":         func(i *OutcomeInspection) { i.OwnershipSHA256 = baseline },
				"baseline":      func(i *OutcomeInspection) { i.UnrelatedSHA256 = i.PlanSHA256 },
				"unknown state": func(i *OutcomeInspection) { i.StateSHA256 = i.PlanSHA256 },
				"procedure":     func(i *OutcomeInspection) { i.ProcedureSHA256 = r.plan.RollbackSHA256 },
				"access":        func(i *OutcomeInspection) { i.AccessPreserved = false },
				"SSH":           func(i *OutcomeInspection) { i.Access.SSHSHA256 = baseline },
				"console":       func(i *OutcomeInspection) { i.Access.ConsoleRecoverySHA256 = baseline },
				"HA":            func(i *OutcomeInspection) { i.Access.HASHA256 = baseline },
				"exclusions":    func(i *OutcomeInspection) { i.Access.ExclusionsSHA256 = baseline },
				"timer":         func(i *OutcomeInspection) { i.Access.LocalExpirySHA256 = baseline },
			} {
				t.Run(name, func(t *testing.T) {
					bad := check
					change(&bad)
					reject(t, r, bad)
				})
			}
		})
	}
}

func TestExpiryWithholdsUnboundPrivateEvidence(t *testing.T) {
	for _, change := range []string{"missing", "extra", "reordered", "repinned", "capsule", "commitments", "untrusted", "missing custody", "withdrawn", "clock", "changed head", "last file"} {
		t.Run(change, func(t *testing.T) {
			s := expiryFixture(t, Isolate, "original_state", 0)
			report, err := s.expiryReport()
			if err != nil {
				t.Fatal(err)
			}
			if raw, err := json.Marshal(report); err != nil || string(raw) != "{}" {
				t.Fatal("private inspection became an export")
			}
			switch change {
			case "missing":
				s.files = s.files[:2]
			case "extra":
				s.files = append(s.files, s.files[1])
			case "reordered":
				s.files[0], s.files[1] = s.files[1], s.files[0]
			case "repinned":
				data, _, ok := readPrivateEvidence(s.files[2], maxOutcomeBytes)
				var doc outcomeDocument
				if !ok || json.Unmarshal(data, &doc) != nil {
					t.Fatal("missing inspection")
				}
				doc.Inspection.StateSHA256 = s.view.Request.Trust.Expected.AfterSHA256
				data, err = json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				s.files[2] = receivedFixture(t, data)
				s.pins.InspectionSHA256[2] = fingerprint(data)
			case "capsule":
				bad := bytes.Clone(s.view.Capsule)
				bad[len(bad)-1] ^= 1
				s.capsule = receivedFixture(t, bad)
				s.verifier.CapsuleSHA256 = fingerprint(bad)
				s.pins.CapsuleSHA256 = fingerprint(bad)
			case "commitments":
				full := signedReview(t, s.view.Directory, s.view.Request, s.view.Selection.History, WithCommitments)
				s.capsule = receivedFixture(t, full.raw)
				s.verifier.Trust = full.trust
				s.verifier.CapsuleSHA256 = fingerprint(full.raw)
				s.pins.CapsuleSHA256 = fingerprint(full.raw)
			case "untrusted":
				s.verifier.Trust.Snapshot.Status = capsule.Revoked
			case "missing custody":
				s.source = journal.CustodiedWindow{}
			}
			calls := 0
			report, err = s.verifier.VerifyReceivedExpiry(s.view.Directory, s.capsule, s.view.Basis, s.files, s.source, func() (OutcomePins, time.Time, error) {
				calls++
				if calls == 2 {
					switch change {
					case "withdrawn":
						return OutcomePins{}, s.at, ErrApproval
					case "clock":
						s.at = s.at.Add(-time.Nanosecond)
					case "changed head":
						s.pins.HeadSHA256 = s.pins.ApprovalSHA256
					case "last file":
						s.files[2] = nil
					}
				}
				return s.current()
			})
			requireNoExpiry(t, report, err)
		})
	}
}

func TestExpiryRequiresRecordedPeerHead(t *testing.T) {
	s := expiryFixture(t, Block, "effect_present", 0)
	a := reviewAuthorization(t, s.view.Request.Trust.Expected.Identity)
	var head [sha256.Size]byte
	var record []byte
	custody := peerread.ReplayCustody{
		Head: func() ([sha256.Size]byte, error) { return head, nil },
		Commit: func(old, next [sha256.Size]byte, raw []byte) error {
			if old != head || next != sha256.Sum256(raw) {
				return ErrApproval
			}
			head, record = next, bytes.Clone(raw)
			return nil
		},
	}
	refresh := func() {
		t.Helper()
		reader, err := peerread.NewRecorded(func() (peerread.Authorization, error) { return a, nil }, func() time.Time { return s.at },
			func(context.Context, v5.NodeIdentity) (peerread.Report, error) {
				return peerread.Report{}, peerread.ErrDisconnected
			},
			time.Second, custody, record)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := reader.Refresh(t.Context())
		if err != nil || len(rows) != 1 {
			t.Fatal("failed to restore private peer selection", err)
		}
		s.view.Reader, s.view.Selection = reader, Selection{Peer: rows[0]}
	}
	refresh()
	want, err := s.expiryDisplay()
	if err != nil || len(want) == 0 {
		t.Fatal("missing initial display", err)
	}
	refresh()
	restored, err := s.expiryDisplay()
	if err != nil || !bytes.Equal(want, restored) {
		t.Fatal("restart changed historical disclosure", err)
	}
	calls := 0
	data, err := s.view.ReadExpiry(s.source, s.files, func() (IncidentAccess, OutcomePins, error) {
		calls++
		if calls == 2 {
			head[0] ^= 1
		}
		return s.access, s.pins, nil
	})
	requireNoStatus(t, data, err)
	if calls != 2 {
		t.Fatal("did not reach the final peer assessment")
	}
	head = sha256.Sum256(record)
	data, err = s.expiryDisplay()
	requireNoStatus(t, data, err)
	refresh()
	got, err := s.expiryDisplay()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("independent reconciliation changed historical disclosure", err)
	}
}
