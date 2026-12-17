package response

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"syswarden-core/incident"
)

func incidentAttempt(t *testing.T, basis incident.ResponseBasis, kind string, edit func(*Plan)) (Request, IncidentPins) {
	t.Helper()
	alert, digest, err := basis.Replay()
	if err != nil {
		t.Fatal(err)
	}
	p := playbookFixture(kind, testStart)
	p.Identity = basis.Trust.Source.Anchor.Cursor.Identity
	p.IncidentID, p.IncidentSHA256, p.PolicySHA256 = alert.IncidentID, digest, basis.Selected.PolicySHA256
	if edit != nil {
		edit(&p)
	}
	p.Scope.TargetSHA256, err = p.TargetDigest()
	if err != nil {
		t.Fatal(err)
	}
	q := signedAttempt(t, p)
	return q, IncidentPins{PlanSHA256: q.Trust.PlanSHA256, IncidentSHA256: digest}
}

func incidentReviewFixture(t *testing.T, kind string, events ...Event) (IncidentReview, IncidentAccess) {
	t.Helper()
	d := privateDir(t, "")
	b := journalBasis(t)
	q, pins := incidentAttempt(t, b, kind, nil)
	checks := 0
	current := func() (IncidentPins, time.Time, error) {
		checks++
		return pins, time.Unix(q.Inspection.ObservedAt, 0), nil
	}
	r, err := BeginForIncident(d, q, b, current)
	if err != nil || r.State() != "pending" || checks != 2 {
		t.Fatal("approved journal intent", err)
	}
	if duplicate, err := BeginForIncident(d, q, b, current); err == nil || duplicate.Head() != "" {
		t.Fatal("repeated intent")
	}
	for _, e := range events {
		r, err = Record(d, r, observe(r, e))
		if err != nil {
			t.Fatal(err)
		}
	}
	c := signedReview(t, d, q, r, RedactedOnly)
	return IncidentReview{Directory: c.dir, Reader: c.reader, Selection: c.item, Request: q, Trust: c.trust, Capsule: c.raw, Basis: b},
		IncidentAccess{ReviewAccess: c.access, IncidentPins: pins}
}

func TestIncidentReviewFromSignedJournal(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		events []Event
		state  string
	}{
		{Block, nil, "pending / Observation missing / Rollback not_applicable"},
		{Quarantine, []Event{Applied, Verified}, "verified / Observation redacted / Rollback not_applicable"},
		{Block, []Event{Applied, Verified, Expired}, "expired / Observation redacted / Rollback not_applicable"},
		{Isolate, []Event{Applied, RollbackStarted}, "partial / Observation redacted / Rollback missing"},
		{Isolate, []Event{Applied, RollbackStarted, Failed}, "failed / Observation redacted / Rollback missing"},
		{Block, []Event{Applied, RollbackStarted, RolledBack}, "rolled_back / Observation redacted / Rollback redacted"},
	} {
		t.Run(tc.kind+"/"+strings.Fields(tc.state)[0], func(t *testing.T) {
			review, a := incidentReviewFixture(t, tc.kind, tc.events...)
			if data, err := json.Marshal(review); err != nil || string(data) != "{}" {
				t.Fatal("review disclosed private inputs")
			}
			calls := 0
			raw, err := review.Read(func() (IncidentAccess, error) { calls++; return a, nil })
			var f IncidentFrame
			if err != nil || calls != 2 || len(raw) > 2048 || json.Unmarshal(raw, &f) != nil || f.Schema != "syswarden.response-incident.v1" ||
				f.Scope != a.ScopeSHA256 || f.Revision != a.FrameRevision || !nonzeroPin(f.Subject) || f.At != review.Selection.History.at+10 ||
				f.Until != review.Trust.Snapshot.FreshUntil || len(f.Lines) != 9 {
				t.Fatal("unauthenticated or expired incident history", err)
			}
			if f.Lines[3] != "Decision block / Severity high" || f.Lines[5] != "Sources missing 1 / Contradictions 0 / Degraded true" ||
				f.Lines[6] != "Playbook "+tc.kind || f.Lines[7] != "History "+tc.state ||
				f.Lines[8] != "Redacted evidence / Completeness unknown / Current protection unverified" {
				t.Fatal("history or uncertainty changed")
			}
			p := review.Request.Trust.Expected
			for _, private := range []string{p.Address, p.Scope.TargetRef, p.Artifact.ObjectID, p.IncidentID, p.Identity.NodeID, p.PolicySHA256,
				a.PlanSHA256, a.IncidentSHA256, a.ApprovalSHA256, a.HeadSHA256, a.CapsuleSHA256, review.Request.Grant.ApproverID} {
				if private != "" && bytes.Contains(raw, []byte(private)) {
					t.Fatal("private value in derived view")
				}
			}
		})
	}
}

func TestIncidentIntentRequiresFreshAuthority(t *testing.T) {
	b := journalBasis(t)
	q, pins := incidentAttempt(t, b, Block, nil)
	start := time.Unix(q.Inspection.ObservedAt, 100)
	reject := func(t *testing.T, q Request, b incident.ResponseBasis, current func() (IncidentPins, time.Time, error)) {
		t.Helper()
		d := privateDir(t, "")
		r, err := BeginForIncident(d, q, b, current)
		entries, readErr := d.ReadDir(-1)
		if err == nil || r.Head() != "" || readErr != nil || len(entries) != 0 {
			t.Fatal("refusal created an intent", err, readErr)
		}
	}
	reject(t, q, b, nil)
	for name, edit := range map[string]func(*Plan){
		"policy":   func(p *Plan) { p.PolicySHA256 = fingerprint([]byte("other")) },
		"epoch":    func(p *Plan) { p.Identity.Epoch = "later" },
		"incident": func(p *Plan) { p.IncidentID = "different" },
		"basis":    func(p *Plan) { p.IncidentSHA256 = fingerprint([]byte("new basis")) },
	} {
		t.Run(name, func(t *testing.T) {
			other, pin := incidentAttempt(t, b, Block, edit)
			reject(t, other, b, func() (IncidentPins, time.Time, error) { return pin, start, nil })
		})
	}
	later := journalBasisAt(t, time.Unix(testStart, 1).UTC().Format(time.RFC3339Nano))
	future, pin := incidentAttempt(t, later, Block, nil)
	reject(t, future, later, func() (IncidentPins, time.Time, error) { return pin, start, nil })
	for _, change := range []string{"revoked", "new plan", "new incident", "clock rollback", "stale inspection"} {
		t.Run(change, func(t *testing.T) {
			calls := 0
			reject(t, q, b, func() (IncidentPins, time.Time, error) {
				calls++
				if calls == 1 {
					return pins, start, nil
				}
				latest, at := pins, start
				switch change {
				case "revoked":
					return pins, start, ErrApproval
				case "new plan":
					latest.PlanSHA256 = fingerprint([]byte("new plan"))
				case "new incident":
					latest.IncidentSHA256 = fingerprint([]byte("new incident"))
				case "clock rollback":
					at = start.Add(-time.Nanosecond)
				case "stale inspection":
					at = start.Add(time.Second)
				}
				return latest, at, nil
			})
			if calls != 2 {
				t.Fatal("missed final authority check")
			}
		})
	}
	current := func() (IncidentPins, time.Time, error) { return pins, start, nil }
	altered := q
	altered.Grant.Revoked = true
	reject(t, altered, b, current)
	altered = q
	altered.Trust.Expected.Scope.TargetRef = "another"
	reject(t, altered, b, current)
	other := b
	other.Records = nil
	reject(t, q, other, current)
	other.Records = append(slices.Clone(b.Records), b.Records[0])
	reject(t, q, other, current)
	for _, signer := range []bool{true, false} {
		changed := q
		if signer {
			changed.Trust.PublicKey = b.Trust.Source.Authority.PublicKey
		} else {
			changed.Grant.PublicKey = b.Trust.Source.Authority.PublicKey
		}
		if _, err := pins.match(changed, b); err == nil {
			t.Fatal("journal authority reused for a response")
		}
	}
}

func TestIncidentReviewRequiresCurrentSelection(t *testing.T) {
	r, a := incidentReviewFixture(t, Block, Applied)
	reject := func(t *testing.T, r IncidentReview, current func() (IncidentAccess, error)) {
		t.Helper()
		if raw, err := r.Read(current); err != ErrProjection || raw != nil {
			t.Fatal("released mismatched private history", err)
		}
	}
	reject(t, r, nil)
	for _, change := range []string{"peer", "plan", "basis", "head", "commitments", "unavailable", "revoked after replay", "changed revision"} {
		t.Run(change, func(t *testing.T) {
			calls := 0
			reject(t, r, func() (IncidentAccess, error) {
				calls++
				grant := a
				switch change {
				case "peer":
					grant.PeerRevision++
				case "plan":
					grant.PlanSHA256 = a.HeadSHA256
				case "basis":
					grant.IncidentSHA256 = a.HeadSHA256
				case "head":
					grant.HeadSHA256 = a.PlanSHA256
				case "commitments":
					grant.Disclosure = WithCommitments
				case "unavailable":
					return grant, ErrProjection
				case "revoked after replay":
					if calls == 2 {
						return grant, ErrProjection
					}
				case "changed revision":
					if calls == 2 {
						grant.FrameRevision++
					}
				}
				return grant, nil
			})
		})
	}
	current := func() (IncidentAccess, error) { return a, nil }
	bad := r
	bad.Capsule = bytes.Clone(r.Capsule)
	bad.Capsule[0] ^= 1
	reject(t, bad, current)
	bad = r
	bad.Basis = journalBasis(t)
	reject(t, bad, current)
	bad = r
	bad.Basis.Records = nil
	reject(t, bad, current)
	bad = r
	bad.Request.Grant.Revoked = true
	reject(t, bad, current)
	bad = r
	bad.Trust.Root = r.Basis.Trust.Source.Authority.PublicKey
	reject(t, bad, current)
	previous := r.Selection.History
	if _, err := Record(r.Directory, previous, observe(previous, Verified)); err != nil {
		t.Fatal(err)
	}
	reject(t, r, current)
}

// Both independent viewers use this synthetic row. The separately signed
// journal tests above exercise real authorization and selection.
func TestIncidentReviewSharedFrame(t *testing.T) {
	alert, _, err := journalBasis(t).Replay()
	if err != nil {
		t.Fatal(err)
	}
	prior, err := os.ReadFile("../../../../testdata/contracts/v5-response-review.json")
	var p responseProof
	if err != nil || json.Unmarshal(prior, &p) != nil {
		t.Fatal("missing response example")
	}
	got, err := json.Marshal(incidentFrame(p, alert))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../../../testdata/contracts/v5-response-incident.json")
	if err != nil || !bytes.Equal(append(got, '\n'), want) {
		t.Fatal("shared response projection changed", err)
	}
}
