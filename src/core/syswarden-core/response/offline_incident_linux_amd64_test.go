//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func offlineIncidentInput(r IncidentReview, a IncidentAccess) OfflineReview {
	return OfflineReview{Request: r.Request, Trust: r.Trust, ApprovalSHA256: a.ApprovalSHA256, HeadSHA256: a.HeadSHA256, CapsuleSHA256: a.CapsuleSHA256}
}

func TestOfflineReceivedIncidentAgreement(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		events []Event
	}{
		{Block, nil},
		{Quarantine, []Event{Applied, Verified}},
		{Block, []Event{Applied, Verified, Expired}},
		{Isolate, []Event{Applied, RollbackStarted, Failed}},
		{Isolate, []Event{Applied, RollbackStarted, RolledBack}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			r, a := incidentReviewFixture(t, tc.kind, tc.events...)
			display, err := r.Read(func() (IncidentAccess, error) { return a, nil })
			var frame IncidentFrame
			if err != nil || json.Unmarshal(display, &frame) != nil || len(frame.Lines) != 9 {
				t.Fatal("missing authorized comparison", err)
			}
			offline := offlineIncidentInput(r, a)
			incoming := receivedFixture(t, r.Capsule)
			if _, err := incoming.Seek(3, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			expected, err := offline.VerifyReceived(r.Directory, incoming, frame.At)
			if err != nil || !expected.Authentic || expected.Complete {
				t.Fatal("invalid redacted evidence", err)
			}
			// A disconnected recipient needs no selected peer or writer receipt.
			r.Reader, r.Selection, r.Capsule = nil, Selection{}, nil
			calls := 0
			report, err := offline.VerifyReceivedIncident(r.Directory, incoming, r.Basis, func() (IncidentPins, time.Time, error) {
				calls++
				return a.IncidentPins, time.Unix(frame.At, 0), nil
			})
			if err != nil || calls != 2 || report.Evidence != expected || !slices.Equal(report.Explanation, frame.Lines[:6]) ||
				report.Explanation[5] != "Sources missing 1 / Contradictions 0 / Degraded true" ||
				!strings.HasPrefix(frame.Lines[7], "History "+report.History+" /") {
				t.Fatal("offline explanation or observation status changed", calls, err)
			}
			if pos, err := incoming.Seek(0, io.SeekCurrent); err != nil || pos != 3 {
				t.Fatal("moved the borrowed cursor", err)
			}
			if data, err := json.Marshal(report); err != nil || string(data) != "{}" {
				t.Fatal("private comparison became an export")
			}
			p := offline.Request.Trust.Expected
			lines := strings.Join(report.Explanation, " ")
			for _, private := range []string{p.Identity.NodeID, p.IncidentID, p.Address, p.Artifact.ObjectID, p.Scope.TargetRef, a.PlanSHA256, a.HeadSHA256, a.CapsuleSHA256, p.PolicySHA256, offline.Request.Grant.ApproverID} {
				if private != "" && strings.Contains(lines, private) {
					t.Fatal("private identifier in explanation")
				}
			}
		})
	}
}

func requireNoOfflineIncident(t *testing.T, report OfflineIncidentReport, err error) {
	t.Helper()
	if err != ErrProjection || report.Evidence != (capsule.Report{}) || report.History != "" || report.Explanation != nil {
		t.Fatal("unverified local evidence produced a partial result", err)
	}
}

func TestOfflineReceivedIncidentRequiresOriginalEvidence(t *testing.T) {
	r, a := incidentReviewFixture(t, Quarantine, Applied, Verified)
	original := offlineIncidentInput(r, a)
	at := r.Selection.History.at + 10
	incoming := receivedFixture(t, r.Capsule)
	for _, change := range []string{"missing source omitted", "decision absent", "wrong decision", "different publication", "anchor", "head", "approval", "incident", "grant", "snapshot", "signer", "capsule", "commitments"} {
		t.Run(change, func(t *testing.T) {
			v, b, pins, file := original, r.Basis, a.IncidentPins, incoming
			switch change {
			case "missing source omitted":
				b.RequiredNativeSources = b.RequiredNativeSources[:1]
				view, digest, err := b.Replay()
				if err != nil || !view.Bound || view.Verdict.Value != "block" || view.MissingSources != 0 || digest == pins.IncidentSHA256 {
					t.Fatal("fixture did not hide the original gap", err)
				}
			case "decision absent":
				b.Records = nil
			case "wrong decision":
				b.Selected.Decision.RecordID = "other"
			case "different publication":
				b = journalBasis(t)
			case "anchor":
				b.Trust.ExpectedNext = b.Trust.Source.Anchor
			case "head":
				v.HeadSHA256 = a.PlanSHA256
			case "approval":
				v.ApprovalSHA256 = a.HeadSHA256
			case "incident":
				pins.IncidentSHA256 = a.HeadSHA256
			case "grant":
				v.Request.Grant.Revoked = true
			case "snapshot":
				v.Trust.SnapshotSHA256 = a.HeadSHA256
			case "signer":
				v.Trust.Root = b.Trust.Source.Authority.PublicKey
			case "capsule":
				data := bytes.Clone(r.Capsule)
				data[len(data)-1] ^= 1
				v.CapsuleSHA256 = fingerprint(data)
				file = receivedFixture(t, data)
			case "commitments":
				full := signedReview(t, r.Directory, r.Request, r.Selection.History, WithCommitments)
				v.Trust = full.trust
				v.CapsuleSHA256 = full.access.CapsuleSHA256
				file = receivedFixture(t, full.raw)
			}
			report, err := v.VerifyReceivedIncident(r.Directory, file, b, func() (IncidentPins, time.Time, error) {
				return pins, time.Unix(at, 0), nil
			})
			requireNoOfflineIncident(t, report, err)
		})
	}
}

func TestOfflineReceivedIncidentRechecksCustody(t *testing.T) {
	for _, change := range []string{"segment", "checkpoint", "history", "later observation", "received file", "snapshot buffer", "decision buffer", "grant", "clock", "trust expired", "access withdrawn"} {
		t.Run(change, func(t *testing.T) {
			r, a := incidentReviewFixture(t, Block, Applied)
			v := offlineIncidentInput(r, a)
			incoming := receivedFixture(t, r.Capsule)
			at := time.Unix(r.Selection.History.at+10, 1)
			calls := 0
			report, err := v.VerifyReceivedIncident(r.Directory, incoming, r.Basis, func() (IncidentPins, time.Time, error) {
				calls++
				if calls == 2 {
					switch change {
					case "segment":
						replaceWithCopy(t, r.Basis.Directory, r.Basis.Name)
					case "checkpoint":
						replaceWithCopy(t, r.Basis.Directory, r.Basis.Name+".checkpoint")
					case "history":
						replaceWithCopy(t, r.Directory, slot(r.Selection.History.plan))
					case "later observation":
						s := r.Selection.History
						if _, err := Record(r.Directory, s, observe(s, Verified)); err != nil {
							t.Fatal(err)
						}
					case "received file":
						if err := incoming.Chmod(0400); err != nil {
							t.Fatal(err)
						}
					case "snapshot buffer":
						v.Trust.Signature[0] ^= 1
					case "decision buffer":
						r.Basis.Records[0].Data[0] ^= 1
					case "grant":
						a.PlanSHA256 = a.HeadSHA256
					case "clock":
						at = at.Add(-time.Nanosecond)
					case "trust expired":
						at = time.Unix(v.Trust.Snapshot.FreshUntil, 0)
					case "access withdrawn":
						return IncidentPins{}, at, ErrApproval
					}
				}
				return a.IncidentPins, at, nil
			})
			if calls != 2 {
				t.Fatal("missed final custody check", calls)
			}
			requireNoOfflineIncident(t, report, err)
		})
	}
}

func TestOfflineReceivedIncidentUsesFinalAssessmentTime(t *testing.T) {
	r, a := incidentReviewFixture(t, Isolate)
	v := offlineIncidentInput(r, a)
	history := r.Selection.History
	e, err := history.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	trust, signer := reviewSigningTrust(t, e, history.deadline)
	v.Trust = trust
	raw := signOffline(t, &v, signer, e, history.deadline-1)
	now := history.deadline - 1
	report, err := v.VerifyReceivedIncident(r.Directory, receivedFixture(t, raw), r.Basis, func() (IncidentPins, time.Time, error) {
		at := time.Unix(now, 0)
		now++
		return a.IncidentPins, at, nil
	})
	if err != nil || !report.Evidence.ApprovalExpired || report.Evidence.EffectExpired || report.Evidence.Observation != capsule.Missing {
		t.Fatal("stale approval status or invented observation", err)
	}
}
