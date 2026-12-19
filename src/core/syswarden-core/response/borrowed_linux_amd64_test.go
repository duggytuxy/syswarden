//go:build linux && amd64

package response

import (
	"bytes"
	"os"
	"testing"
	"time"

	"syswarden-core/incident"
)

func TestIncidentReviewBorrowedInputs(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		for name, mutate := range map[string]func(IncidentReview){
			"journal signer":     func(r IncidentReview) { r.Basis.Trust.Source.Authority.PublicKey[0] ^= 1 },
			"source selection":   func(r IncidentReview) { r.Basis.RequiredNativeSources[0] = "changed" },
			"supplement":         func(r IncidentReview) { r.Basis.Records[0].Data[0] ^= 1 },
			"plan":               func(r IncidentReview) { r.Request.Document[0] ^= 1 },
			"approver":           func(r IncidentReview) { r.Request.Grant.PublicKey[0] ^= 1 },
			"capsule signer":     func(r IncidentReview) { r.Trust.Snapshot.Signer[0] ^= 1 },
			"snapshot signature": func(r IncidentReview) { r.Trust.Signature[0] ^= 1 },
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				r, g := incidentReviewFixture(t, kind)
				n := 0
				data, err := r.Read(func() (IncidentAccess, error) {
					n++
					if n == 2 {
						mutate(r)
					}
					return g, nil
				})
				if err != ErrProjection || data != nil || n != 2 {
					t.Fatal("released a changed incident")
				}
			})
		}
	}
}

func TestIncidentIntentBorrowedBasis(t *testing.T) {
	b := journalBasis(t)
	q, pins := incidentAttempt(t, b, Block, nil)
	d := privateDir(t, "")
	calls := 0
	r, err := BeginForIncident(d, q, b, func() (IncidentPins, time.Time, error) {
		calls++
		if calls == 2 {
			b.Trust.Source.Authority.PublicKey[0] ^= 1
		}
		return pins, time.Unix(q.Inspection.ObservedAt, 0), nil
	})
	names, e := os.ReadDir(d.Name())
	if err != ErrApproval || r.Head() != "" || calls != 2 || e != nil || len(names) != 0 {
		t.Fatal("intent after input change")
	}
}

func TestIncidentRecoveryBorrowedBasis(t *testing.T) {
	r, a := incidentReviewFixture(t, Quarantine)
	g := RecoveryAccess{IncidentAccess: a, Proposed: observe(r.Selection.History, Applied)}
	n := 0
	state, err := r.InspectAcknowledgement(func() (RecoveryAccess, error) {
		n++
		if n == 2 {
			r.Request.ApprovalSignature[0] ^= 1
		}
		return g, nil
	})
	if n != 2 || state != "" || err != ErrProjection {
		t.Fatal("released a stale recovery diagnostic")
	}
	r.Basis.Claims = make([][]byte, incident.MaxRelations+1)
	if _, ok := r.frozen(); ok {
		t.Fatal("oversized selection accepted")
	}
}

func TestIncidentIntentRejectsTemporarySubstitution(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			b := journalBasis(t)
			q, pins := incidentAttempt(t, b, kind, nil)
			d := privateDir(t, "")
			calls := 0
			r, err := BeginForIncident(d, q, b, func() (IncidentPins, time.Time, error) {
				calls++
				// A second callback would restore the approved bytes.
				q.ApprovalSignature[0] ^= 1
				return pins, time.Unix(q.Inspection.ObservedAt, 0), nil
			})
			names, e := os.ReadDir(d.Name())
			if calls != 1 || err != ErrApproval || r.Head() != "" || e != nil || len(names) != 0 {
				t.Fatal("temporary substitution reached replay or recorded an intent")
			}
		})
	}
}

func TestIncidentReviewStopsAtChangedInput(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		for _, mode := range []string{"history", "acknowledgement"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				r, a := incidentReviewFixture(t, kind)
				prefix := r.Selection.History
				g := RecoveryAccess{IncidentAccess: a, Proposed: observe(prefix, Applied)}
				root, err := os.OpenRoot(r.Directory.Name())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = root.Close() }()
				name := slot(prefix.plan)
				before, err := root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				// The order is incident grant, peer, incident grant, peer.
				// A subsequent callback would undo the temporary change.
				for i, data := range [][]byte{r.Basis.Records[0].Data, r.Trust.Signature, r.Request.Document, r.Capsule} {
					calls := 0
					boundary := func() {
						calls++
						if calls == i+1 || calls == i+2 {
							data[0] ^= 1
						}
					}
					active := false
					r.Reader, r.Selection.Peer = reviewReader(t, prefix.plan.Identity, func() time.Time {
						if active {
							boundary()
						}
						return time.Unix(prefix.at+10, 0)
					})
					active = true
					if mode == "history" {
						raw, err := r.Read(func() (IncidentAccess, error) { boundary(); return a, nil })
						if raw != nil || err != ErrProjection {
							t.Fatal("released changed history", i+1)
						}
					} else {
						state, err := r.InspectAcknowledgement(func() (RecoveryAccess, error) { boundary(); return g, nil })
						if state != "" || err != ErrProjection {
							t.Fatal("released changed diagnostic", i+1)
						}
					}
					if calls != i+1 {
						t.Fatal("missed authorization boundary", i+1, calls)
					}
					data[0] ^= 1
				}
				after, err := root.ReadFile(name)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("rejected review modified the ledger")
				}
			})
		}
	}
}

func TestReviewEvidenceRejectsTemporarySubstitution(t *testing.T) {
	c := newReview(t, Block, WithCommitments, Applied, Verified)
	calls := 0
	active := false
	c.reader, c.item.Peer = reviewReader(t, c.item.History.plan.Identity, func() time.Time {
		if active {
			calls++
			c.trust.Root[0] ^= 1
		}
		return time.Unix(c.item.History.at+10, 0)
	})
	active = true
	if data, err := c.read(); err != ErrProjection || data != nil || calls != 1 {
		t.Fatal("changed root reached another lookup or disclosure")
	}
}
