//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"syswarden-core/capsule"
	"syswarden-core/incident"
	"syswarden-core/journal"
)

type outcomeSender struct {
	*outcomeCase
	source    journal.CustodiedWindow
	grant     OutcomeExportGrant
	recipient string
}

func committedSource(t *testing.T, b incident.ResponseBasis) journal.CustodiedWindow {
	t.Helper()
	anchor, protected := privateDir(t, ""), privateDir(t, "")
	enrollment := journal.CustodyEnrollment{Initial: b.Trust.Source.Anchor, Authority: b.Trust.Source.Authority}
	a, err := journal.CreateAnchorStore(anchor, enrollment.Initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := journal.BootstrapLocalCustody(protected, enrollment); err != nil {
		t.Fatal(err)
	}
	open := func() *journal.LocalCustody {
		backend, err := journal.OpenLocalCustody(protected, enrollment, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = backend.Close() })
		return backend
	}
	writer := open()
	limits := journal.Limits{MaxBytes: b.Trust.MaxBytes, MaxFrames: b.Trust.MaxFrames}
	if head, err := journal.CommitCustodiedPublication(writer, anchor, b.Directory, b.Name, limits); err != nil || head != b.Trust.ExpectedNext {
		t.Fatal("commit failed", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return journal.CustodiedWindow{Custody: open(), AnchorDirectory: anchor}
}

func senderFixture(t *testing.T, c *outcomeCase) *outcomeSender {
	t.Helper()
	b := c.view.Basis
	recipient := fingerprint([]byte("synthetic approved recipient"))
	return &outcomeSender{outcomeCase: c, recipient: recipient,
		source: committedSource(t, b),
		grant: OutcomeExportGrant{OutcomePins: c.pins, RecipientSHA256: recipient, Checkpoint: b.Trust.ExpectedNext,
			SnapshotSHA256: c.verifier.Trust.SnapshotSHA256, Disclosure: RedactedOnly, Revision: 3, Enabled: true,
			ValidFrom: c.at.Unix(), ValidUntil: c.at.Unix() + 40}}
}

func (s *outcomeSender) export(current func() (OutcomeExportGrant, time.Time, error)) ([]byte, error) {
	return s.verifier.ExportOutcome(s.view.Directory, s.capsule, s.view.Basis, s.files, s.source, s.recipient, current)
}

func (s *outcomeSender) authorize() (OutcomeExportGrant, time.Time, error) {
	return s.grant, s.at, nil
}

func (s *outcomeSender) refuse(t *testing.T, current func() (OutcomeExportGrant, time.Time, error)) {
	t.Helper()
	if raw, err := s.export(current); err != ErrProjection || raw != nil {
		t.Fatal("refusal exposed capsule bytes", err)
	}
}

func TestCustodiedIncidentStopsAtAnchorReplacement(t *testing.T) {
	for boundary, stage := range []string{"initial grant", "initial peer", "final grant", "final peer"} {
		t.Run(stage, func(t *testing.T) {
			s := senderFixture(t, newOutcomeCase(t, Isolate, Applied, Verified))
			view := s.view
			view.Basis = view.Basis.WithCustody(s.source)
			current := func() (IncidentAccess, error) { return s.access, nil }
			before, err := view.Read(current)
			if err != nil || !bytes.Contains(before, []byte("Sources missing 1 / Contradictions 0 / Degraded true")) {
				t.Fatal("lost the original degraded explanation", err)
			}
			calls := 0
			check := func() {
				calls++
				if calls == boundary+1 {
					replaceWithCopy(t, s.source.AnchorDirectory, "continuity-v1.swa")
				}
			}
			active := false
			view.Reader, view.Selection.Peer = reviewReader(t, view.Request.Trust.Expected.Identity, func() time.Time {
				if active {
					check()
				}
				return s.at
			})
			active = true
			raw, err := view.Read(func() (IncidentAccess, error) {
				check()
				return current()
			})
			if err != ErrProjection || raw != nil || calls != boundary+1 {
				t.Fatal("replaced anchor reached another lookup or display", calls, err)
			}
			// A separately authorized historical read still describes the
			// same decision, with the original missing source visible.
			after, err := s.view.Read(current)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatal("historical explanation changed", err)
			}
		})
	}
}

func TestOutcomeExportWithholdsCapsuleOnAnchorReplacement(t *testing.T) {
	for boundary, stage := range []string{"initial grant", "final grant"} {
		t.Run(stage, func(t *testing.T) {
			s := senderFixture(t, newOutcomeCase(t, Block, Applied, Verified, RollbackStarted, RolledBack))
			calls := 0
			s.refuse(t, func() (OutcomeExportGrant, time.Time, error) {
				calls++
				if calls == boundary+1 {
					replaceWithCopy(t, s.source.AnchorDirectory, "continuity-v1.swa")
				}
				return s.authorize()
			})
			if calls != boundary+1 || s.source.CheckHead(s.view.Basis.Trust) != nil {
				t.Fatal("wrong refusal boundary or altered ledger content", calls)
			}
			if report, err := s.verifier.VerifyReceived(s.view.Directory, s.capsule, s.at.Unix()); err != nil ||
				!report.Authentic || report.Complete || report.RollbackResult != capsule.Redacted {
				t.Fatal("refusal changed the private redacted capsule", err)
			}
		})
	}
}

func TestOutcomeExportPreservesIncidentExplanation(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			events := []Event{Applied, Verified}
			if kind != Quarantine {
				events = append(events, RollbackStarted, RolledBack)
			}
			c := newOutcomeCase(t, kind, events...)
			s := senderFixture(t, c)
			display, err := c.view.Read(func() (IncidentAccess, error) { return c.access, nil })
			var frame IncidentFrame
			if err != nil || json.Unmarshal(display, &frame) != nil || len(frame.Lines) != 9 || frame.Lines[5] != "Sources missing 1 / Contradictions 0 / Degraded true" {
				t.Fatal("lost the original explanation", err)
			}
			custodied := c.view.Basis.WithCustody(s.source)
			alert, digest, err := custodied.Replay()
			if err != nil || digest != s.grant.IncidentSHA256 || !slices.Equal(incidentExplanation(alert), frame.Lines[:6]) {
				t.Fatal("current replay changed the incident", err)
			}
			raw, err := s.export(s.authorize)
			if err != nil {
				t.Fatal(err)
			}
			// Give the independent process only the exported copy and its
			// own synthetic private inputs. It receives no sender grant.
			c.capsule = receivedFixture(t, raw)
			clear(raw)
			evidence, err := c.verifier.VerifyReceived(c.view.Directory, c.capsule, frame.At)
			if err != nil {
				t.Fatal(err)
			}
			want := OutcomeReview{
				OfflineIncidentReport: OfflineIncidentReport{Evidence: evidence, History: c.view.Selection.History.State(), Explanation: frame.Lines[:6]},
				Kind:                  kind, Timeline: c.timeline,
			}
			checkOutcomeRecipient(t, c, outcomeDigest(t, want))
			c.view.Basis.RequiredNativeSources = c.view.Basis.RequiredNativeSources[:1]
			s.refuse(t, s.authorize)
		})
	}
}

func TestOutcomeExportReleasesOnlySignedRedaction(t *testing.T) {
	c := newOutcomeCase(t, Block, Applied, Verified, Expired, RollbackStarted, RolledBack)
	s := senderFixture(t, c)
	if _, err := s.capsule.Seek(5, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	calls := 0
	raw, err := s.export(func() (OutcomeExportGrant, time.Time, error) { calls++; return s.authorize() })
	if err != nil || calls != 2 || len(raw) > capsule.MaxBytes || !bytes.Equal(raw, c.view.Capsule) || fingerprint(raw) != s.grant.CapsuleSHA256 {
		t.Fatal("export changed the approved bytes", err)
	}
	if pos, err := s.capsule.Seek(0, io.SeekCurrent); err != nil || pos != 5 {
		t.Fatal("moved the caller's cursor", err)
	}
	for _, value := range []any{s.grant, s.source} {
		if data, err := json.Marshal(value); err != nil || string(data) != "{}" {
			t.Fatal("disclosure metadata became an export")
		}
	}
	for _, pin := range append(s.grant.InspectionSHA256[:], s.recipient, s.grant.UnrelatedSHA256) {
		value, err := hex.DecodeString(pin)
		if err != nil || bytes.Contains(raw, value) || bytes.Contains(raw, []byte(pin)) {
			t.Fatal("private inspection or recipient digest disclosed")
		}
	}
	e, err := c.view.Selection.History.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	report, err := capsule.Verify(raw, e, c.verifier.Trust, c.at.Unix())
	if err != nil || !report.Authentic || report.Complete || report.Observation != capsule.Redacted || report.RollbackResult != capsule.Redacted || !report.EffectExpired {
		t.Fatal("redaction or expiration changed", err)
	}
	// Matching external pins cannot authorize an appended private field,
	// even when the approved signature and every original byte survive.
	extended := append(bytes.Clone(raw), []byte("synthetic private canary")...)
	if len(extended) > capsule.MaxBytes {
		t.Fatal("fixture would test the size limit instead of canonical disclosure")
	}
	s.capsule = receivedFixture(t, extended)
	s.verifier.CapsuleSHA256 = fingerprint(extended)
	s.grant.CapsuleSHA256 = s.verifier.CapsuleSHA256
	s.refuse(t, s.authorize)
	// A genuine full capsule and matching external pins still cannot be released.
	full := signedReview(t, c.view.Directory, c.view.Request, c.view.Selection.History, WithCommitments)
	s.capsule = receivedFixture(t, full.raw)
	s.verifier.Trust = full.trust
	s.grant.SnapshotSHA256 = full.trust.SnapshotSHA256
	s.verifier.CapsuleSHA256 = fingerprint(full.raw)
	s.grant.CapsuleSHA256 = s.verifier.CapsuleSHA256
	s.refuse(t, s.authorize)
}

func TestOutcomeExportRefusesUnconfirmedRollback(t *testing.T) {
	for _, state := range []string{"expired", "partial", "failed", "lost acknowledgement"} {
		t.Run(state, func(t *testing.T) {
			events := []Event{Applied, Verified}
			if state == "expired" {
				events = append(events, Expired)
			} else if state != "lost acknowledgement" {
				events = append(events, RollbackStarted)
			}
			c := newOutcomeCase(t, Isolate, events...)
			r := c.view.Selection.History
			latest := r
			if state == "failed" || state == "lost acknowledgement" {
				event := Failed
				if state == "lost acknowledgement" {
					event = RollbackStarted
				}
				var err error
				latest, err = Record(c.view.Directory, r, observe(r, event))
				if err != nil {
					t.Fatal(err)
				}
				if state == "failed" {
					c.checkpoint(t, c.view.Directory, c.view.Request, latest)
				}
			}
			s := senderFixture(t, c)
			if state != "lost acknowledgement" {
				review, err := c.verifier.VerifyReceivedIncident(c.view.Directory, c.capsule, c.view.Basis, func() (IncidentPins, time.Time, error) {
					return c.pins.IncidentPins, c.at, nil
				})
				if err != nil || review.History != state || !review.Evidence.Authentic {
					t.Fatal("valid incomplete history lost", err)
				}
			}
			s.refuse(t, s.authorize)
			if got, err := Recover(c.view.Directory, latest.plan, latest.approvalHash, latest.head); err != nil || got != latest {
				t.Fatal("export refusal altered the durable attempt", err)
			}
		})
	}
}

func TestOutcomeExportRejectsGrantAndCustodyChanges(t *testing.T) {
	for _, change := range []string{"recipient", "read only", "revoked", "revision", "expired", "clock", "checkpoint", "snapshot", "disclosure", "head", "inspection", "authorization", "late custody", "missing custody", "selected decision"} {
		t.Run(change, func(t *testing.T) {
			s := senderFixture(t, newOutcomeCase(t, Quarantine, Applied, Verified))
			if change == "recipient" {
				s.recipient = s.grant.IncidentSHA256
			}
			if change == "read only" {
				s.grant.Enabled = false
			}
			if change == "missing custody" {
				s.source = journal.CustodiedWindow{}
			}
			if change == "selected decision" {
				s.view.Basis.Records = nil
			}
			calls := 0
			s.refuse(t, func() (OutcomeExportGrant, time.Time, error) {
				calls++
				if calls == 2 {
					switch change {
					case "revoked":
						s.grant.Revoked = true
					case "revision":
						s.grant.Revision++
					case "expired":
						s.at = time.Unix(s.grant.ValidUntil, 0)
					case "clock":
						s.at = s.at.Add(-time.Nanosecond)
					case "checkpoint":
						s.grant.Checkpoint.NextSequence++
					case "snapshot":
						s.grant.SnapshotSHA256 = s.grant.PlanSHA256
					case "disclosure":
						s.grant.Disclosure = WithCommitments
					case "head":
						s.grant.HeadSHA256 = s.grant.PlanSHA256
					case "inspection":
						s.grant.InspectionSHA256[0] = s.grant.PlanSHA256
					case "authorization":
						return OutcomeExportGrant{}, s.at, errors.New("grant withdrawn")
					case "late custody":
						lease, err := s.source.Custody.Acquire()
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = lease.Close() })
					}
				}
				return s.authorize()
			})
			if change == "late custody" && calls != 2 {
				t.Fatal("missing final authority lookup")
			}
		})
	}
}
