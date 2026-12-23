//go:build linux && amd64

package response

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

func TestOfflineDiagnosisMatchesPrivateRecovery(t *testing.T) {
	for _, tc := range []struct {
		kind  string
		prior []Event
		event Event
	}{
		{Block, nil, Applied},
		{Block, []Event{Applied, Verified}, Expired},
		{Isolate, []Event{Applied}, RollbackStarted},
		{Isolate, []Event{Applied, RollbackStarted}, Failed},
		{Block, []Event{Applied, RollbackStarted}, RolledBack},
		{Quarantine, []Event{Applied}, Verified},
	} {
		t.Run(tc.kind+"/"+string(tc.event), func(t *testing.T) {
			c := recoveredAppendFixture(t, tc.kind, tc.event, tc.prior...)
			v, pins := offlineAppendInput(c)
			current := OfflineProposal{IncidentPins: pins.IncidentPins, Proposed: pins.Proposed}
			if encoded, err := json.Marshal(current); err != nil || string(encoded) != "{}" {
				t.Fatal("private proposal leaked")
			}
			view := c.view
			dir := privateDir(t, view.Directory.Name())
			prefix := receivedFixture(t, view.Capsule)
			previous := view.Selection.History
			view.Selection.History = Receipt{}
			at := time.Unix(c.next.at+10, 0)
			for _, expected := range []AppendState{PreviousOnly, ProposedPresent} {
				if expected == ProposedPresent {
					if _, err := Record(dir, previous, pins.Proposed); err != nil {
						t.Fatal(err)
					}
				}
				want, err := view.InspectAcknowledgement(func() (RecoveryAccess, error) { return c.access.RecoveryAccess, nil })
				if err != nil || want != expected {
					t.Fatal("private diagnosis lost the acknowledged prefix", err)
				}
				calls := 0
				got, err := v.InspectReceivedAcknowledgement(dir, prefix, view.Basis, func() (OfflineProposal, time.Time, error) {
					calls++
					return current, at, nil
				})
				if err != nil || got != want || calls != 2 {
					t.Fatal("offline diagnosis disagreed", err)
				}
			}
			// A byte diagnosis must not relax ordinary historical review.
			report, err := v.VerifyReceivedIncident(dir, prefix, view.Basis, func() (IncidentPins, time.Time, error) {
				return pins.IncidentPins, at, nil
			})
			requireNoOfflineIncident(t, report, err)
		})
	}
}

func TestOfflineDiagnosisRequiresOrderedProposal(t *testing.T) {
	for _, present := range []bool{false, true} {
		c := recoveredAppendFixture(t, Quarantine, Applied)
		previous := c.view.Selection.History
		c.view.Capsule = c.sign(t, previous, c.next.at+1, true)
		c.access.CapsuleSHA256 = fingerprint(c.view.Capsule)
		if present {
			if _, err := Record(c.view.Directory, previous, c.access.Proposed); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := c.view.InspectAcknowledgement(func() (RecoveryAccess, error) {
			return c.access.RecoveryAccess, nil
		}); got != "" || err != ErrProjection {
			t.Fatal("private diagnosis accepted a backdated proposal")
		}
		v, p := offlineAppendInput(c)
		got, err := v.InspectReceivedAcknowledgement(c.view.Directory, receivedFixture(t, c.view.Capsule), c.view.Basis, func() (OfflineProposal, time.Time, error) {
			return OfflineProposal{IncidentPins: p.IncidentPins, Proposed: p.Proposed}, time.Unix(c.next.at+10, 0), nil
		})
		if got != "" || err != ErrProjection {
			t.Fatal("offline diagnosis accepted a backdated proposal")
		}
	}
}

func TestOfflineDiagnosisRefusesUncertainInput(t *testing.T) {
	for _, change := range []string{"torn", "extra", "proposal", "withdrawn", "prefix", "journal", "history", "expired", "reversed", "incident"} {
		t.Run(change, func(t *testing.T) {
			c := recoveredAppendFixture(t, Block, Applied)
			v, pins := offlineAppendInput(c)
			r := c.view
			prefix := receivedFixture(t, r.Capsule)
			if _, err := Record(r.Directory, r.Selection.History, pins.Proposed); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(r.Directory.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			name := slot(c.next.plan)
			read := func() []byte {
				raw, err := root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			switch change {
			case "torn":
				raw := read()
				if err := root.WriteFile(name, raw[:len(raw)-1], 0600); err != nil {
					t.Fatal(err)
				}
			case "extra":
				if _, err := Record(r.Directory, c.next, observe(c.next, Verified)); err != nil {
					t.Fatal(err)
				}
			case "incident":
				r.Basis.Records = nil
			}
			before := read()
			calls := 0
			got, err := v.InspectReceivedAcknowledgement(r.Directory, prefix, r.Basis, func() (OfflineProposal, time.Time, error) {
				calls++
				at := time.Unix(c.next.at+10, 0)
				if calls == 2 {
					switch change {
					case "proposal":
						pins.Proposed.EvidenceSHA256 = pins.PlanSHA256
					case "withdrawn":
						return OfflineProposal{}, at, errors.New("withdrawn")
					case "prefix":
						if err := prefix.Chmod(0400); err != nil {
							t.Fatal(err)
						}
					case "journal":
						replaceWithCopy(t, r.Basis.Directory, r.Basis.Name)
					case "history":
						replaceWithCopy(t, r.Directory, name)
					case "expired":
						at = time.Unix(v.Trust.Snapshot.FreshUntil, 0)
					case "reversed":
						at = at.Add(-time.Nanosecond)
					}
				}
				return OfflineProposal{IncidentPins: pins.IncidentPins, Proposed: pins.Proposed}, at, nil
			})
			if err != ErrProjection || got != "" || !bytes.Equal(before, read()) {
				t.Fatal("ambiguous evidence yielded a state or modified the log", err)
			}
		})
	}
}
