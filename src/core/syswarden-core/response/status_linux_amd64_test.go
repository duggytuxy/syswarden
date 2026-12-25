//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"syswarden-core/journal"
)

func (s *outcomeSender) pendingInspection() PendingInspection {
	q := s.view.Request
	check := PendingInspection{IncidentPins: s.pins.IncidentPins, Plan: q.Trust.Expected,
		Inspection: q.Inspection, ApprovalSHA256: s.pins.ApprovalSHA256, HeadSHA256: s.pins.HeadSHA256}
	check.Inspection.ObservedAt = s.at.Unix()
	return check
}

func (s *outcomeSender) readStatus(pending bool) ([]byte, error) {
	if pending {
		return s.view.ReadPending(s.source, func() (IncidentAccess, PendingInspection, error) {
			return s.access, s.pendingInspection(), nil
		})
	}
	return s.view.ReadOutcome(s.source, s.files, func() (IncidentAccess, OutcomePins, error) {
		return s.access, s.pins, nil
	})
}

func requireNoStatus(t *testing.T, data []byte, err error) {
	t.Helper()
	if err != ErrProjection || data != nil {
		t.Fatal("status refusal released a display", err)
	}
}

func TestIncidentStatusKeepsHistoricalExplanation(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		cases := map[string][]Event{"pending": nil, "verified": {Applied, Verified}}
		if kind != Quarantine {
			cases["rolled_back"] = []Event{Applied, Verified, Expired, RollbackStarted, RolledBack}
		}
		for state, events := range cases {
			t.Run(kind+"/"+state, func(t *testing.T) {
				s := senderFixture(t, newOutcomeCase(t, kind, events...))
				pending := state == "pending"
				grant := func() (IncidentAccess, error) { return s.access, nil }
				expected, err := s.view.Read(grant)
				var frame IncidentFrame
				if err != nil || json.Unmarshal(expected, &frame) != nil || len(frame.Lines) != 9 ||
					!strings.HasPrefix(frame.Lines[7], "History "+state+" /") ||
					frame.Lines[5] != "Sources missing 1 / Contradictions 0 / Degraded true" {
					t.Fatal("missing historical explanation", err)
				}
				history := s.view.Selection.History
				for _, retained := range []Receipt{history, {}} {
					s.view.Selection.History = retained
					got, err := s.readStatus(pending)
					if err != nil || !bytes.Equal(got, expected) {
						t.Fatal("status changed the authorized historical display", err)
					}
				}
				if got, err := s.view.Read(grant); err != ErrProjection || got != nil {
					t.Fatal("ordinary review accepted a missing receipt")
				}
				// Independently reopen the private capsule and transaction.
				report, err := s.verifier.VerifyReceivedIncident(s.view.Directory, s.capsule, s.view.Basis,
					func() (IncidentPins, time.Time, error) { return s.pins.IncidentPins, s.at, nil })
				if err != nil || report.History != state || !slices.Equal(report.Explanation, frame.Lines[:6]) {
					t.Fatal("offline explanation disagrees with display", err)
				}
				data, err := s.readStatus(!pending)
				requireNoStatus(t, data, err)
				s.view.Selection.History = history
				s.view.Selection.History.at++
				data, err = s.readStatus(pending)
				requireNoStatus(t, data, err)
				s.view.Selection.History = Receipt{}
				s.view.Basis.RequiredNativeSources = s.view.Basis.RequiredNativeSources[:1]
				data, err = s.readStatus(pending)
				requireNoStatus(t, data, err)
			})
		}
	}
}

func TestPendingDisplayChecksBothPeerAssessments(t *testing.T) {
	for _, change := range []string{"deadline", "expired", "future inspection", "crossed second", "wrong head", "unsafe", "withdrawn", "changed plan", "later write"} {
		t.Run(change, func(t *testing.T) {
			s := senderFixture(t, newOutcomeCaseWithPlan(t, Block, func(p *Plan) { p.ExpiresAt = p.IssuedAt + 30 }))
			history := s.view.Selection.History
			s.view.Selection.History = Receipt{}
			if change == "expired" {
				s.at = time.Unix(history.deadline, 0)
			}
			start := s.at
			grants, peers := 0, 0
			active := false
			s.view.Reader, s.view.Selection.Peer = reviewReader(t, history.plan.Identity, func() time.Time {
				if active {
					peers++
					if change == "crossed second" && peers == 2 {
						return start.Add(time.Second)
					}
				}
				return start
			})
			active = true
			data, err := s.view.ReadPending(s.source, func() (IncidentAccess, PendingInspection, error) {
				grants++
				check := s.pendingInspection()
				switch change {
				case "wrong head":
					check.HeadSHA256 = check.ApprovalSHA256
				case "future inspection":
					check.Inspection.ObservedAt++
				case "unsafe":
					check.Inspection.AccessPreserved = false
				case "changed plan":
					if grants == 2 {
						check.Plan.Scope.TargetRef = "other"
					}
				case "withdrawn":
					if grants == 2 {
						return IncidentAccess{}, PendingInspection{}, ErrApproval
					}
				case "later write":
					if grants == 2 {
						var err error
						history, err = Record(s.view.Directory, history, observe(history, Applied))
						if err != nil {
							t.Fatal(err)
						}
					}
				}
				return s.access, check, nil
			})
			if change == "deadline" {
				var frame IncidentFrame
				if err != nil || grants != 2 || peers != 2 || json.Unmarshal(data, &frame) != nil ||
					frame.Until != history.deadline || frame.At != start.Unix() {
					t.Fatal("pending display extended the approval window", err)
				}
			} else {
				requireNoStatus(t, data, err)
			}
			if change == "expired" {
				s.view.Selection.History = history
				frame, err := s.view.Read(func() (IncidentAccess, error) { return s.access, nil })
				if err != nil || !bytes.Contains(frame, []byte("History pending / Observation missing")) {
					t.Fatal("expired proposal lost its separately authorized history", err)
				}
			}
			if got, err := Recover(s.view.Directory, history.plan, history.approvalHash, history.head); err != nil || got != history {
				t.Fatal("display changed the last acknowledged history", err)
			}
		})
	}
}

func TestOutcomeDisplayKeepsInspectionCustody(t *testing.T) {
	for _, change := range []string{"missing file", "same file", "wrong baseline", "wrong head", "wrong capsule", "wrong incident", "missing custody",
		"changed pin", "changed viewer", "first grant", "first peer", "last grant", "last peer", "lost custody", "peer expired"} {
		t.Run(change, func(t *testing.T) {
			s := senderFixture(t, newOutcomeCase(t, Isolate, Applied, Verified, RollbackStarted, RolledBack))
			s.view.Selection.History = Receipt{}
			switch change {
			case "missing file":
				s.files = s.files[:3]
			case "same file":
				s.files[2] = s.files[0]
			case "wrong baseline":
				s.pins.UnrelatedSHA256 = s.pins.IncidentSHA256
			case "wrong head":
				s.pins.HeadSHA256 = s.pins.ApprovalSHA256
			case "wrong capsule":
				s.pins.CapsuleSHA256 = s.pins.ApprovalSHA256
			case "wrong incident":
				s.pins.IncidentSHA256 = s.pins.PlanSHA256
			case "missing custody":
				s.source = journal.CustodiedWindow{}
			}
			grants, peers := 0, 0
			active := false
			s.view.Reader, s.view.Selection.Peer = reviewReader(t, s.view.Request.Trust.Expected.Identity, func() time.Time {
				if active {
					peers++
					if change == "first peer" && peers == 1 || change == "last peer" && peers == 2 {
						s.files[0] = nil
					}
					if change == "peer expired" && peers == 2 {
						return s.at.Add(90 * time.Second)
					}
				}
				return s.at
			})
			active = true
			data, err := s.view.ReadOutcome(s.source, s.files, func() (IncidentAccess, OutcomePins, error) {
				grants++
				if change == "first grant" && grants == 1 || change == "last grant" && grants == 2 {
					s.files[0] = nil
				}
				if grants == 2 {
					switch change {
					case "changed pin":
						s.pins.InspectionSHA256[0] = s.pins.ApprovalSHA256
					case "changed viewer":
						s.access.FrameRevision++
					case "lost custody":
						interruptCustody(t, s.source)
					}
				}
				return s.access, s.pins, nil
			})
			requireNoStatus(t, data, err)
			switch change {
			case "first grant", "first peer", "last grant", "last peer":
				want := map[string]int{"first grant": 1, "first peer": 2, "last grant": 3, "last peer": 4}
				if grants+peers != want[change] {
					t.Fatal("missing inspection did not stop the next lookup")
				}
			}
		})
	}
}

func TestOutcomeDisplayRefusesUnconfirmedHistory(t *testing.T) {
	for _, state := range []string{"expired", "partial", "failed"} {
		t.Run(state, func(t *testing.T) {
			last := RollbackStarted
			if state == "expired" {
				last = Expired
			}
			c := newOutcomeCase(t, Isolate, Applied, Verified, last)
			if state == "failed" {
				r := c.view.Selection.History
				next, err := Record(c.view.Directory, r, observe(r, Failed))
				if err != nil {
					t.Fatal(err)
				}
				c.checkpoint(t, c.view.Directory, c.view.Request, next)
			}
			s := senderFixture(t, c)
			history, err := s.view.Read(func() (IncidentAccess, error) { return s.access, nil })
			if err != nil || !bytes.Contains(history, []byte("History "+state+" /")) {
				t.Fatal("unconfirmed history lost its original state", err)
			}
			s.view.Selection.History = Receipt{}
			for _, pending := range []bool{false, true} {
				got, err := s.readStatus(pending)
				requireNoStatus(t, got, err)
			}
		})
	}
}
