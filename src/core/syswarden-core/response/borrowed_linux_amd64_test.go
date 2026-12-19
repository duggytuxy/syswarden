//go:build linux && amd64

package response

import (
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
