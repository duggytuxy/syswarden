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

func TestIncidentIntentStopsAtJournalReplacement(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		for _, suffix := range []string{"", ".checkpoint"} {
			for index, stage := range []string{"before replay", "after replay"} {
				t.Run(kind+"/"+stage+suffix, func(t *testing.T) {
					b := journalBasis(t)
					q, pins := incidentAttempt(t, b, kind, nil)
					d := privateDir(t, "")
					calls := 0
					r, err := BeginForIncident(d, q, b, func() (IncidentPins, time.Time, error) {
						calls++
						if calls == index+1 {
							replaceWithCopy(t, b.Directory, b.Name+suffix)
						}
						return pins, time.Unix(q.Inspection.ObservedAt, 0), nil
					})
					files, readErr := d.ReadDir(-1)
					if err != ErrApproval || r != (Receipt{}) || calls != index+1 || readErr != nil || len(files) != 0 {
						t.Fatal("changed publication reached a later grant or intent", err, calls, readErr)
					}
				})
			}
		}
	}
}

// A valid later append still invalidates the historical result if it arrives
// after locked replay but before the last peer lookup returns.
func TestReviewRefusesAdvancedHistory(t *testing.T) {
	for _, mode := range []string{"ordinary", "incident", "previous only", "proposed present", "signed successor", "received successor"} {
		t.Run(mode, func(t *testing.T) {
			c := recoveredAppendFixture(t, Quarantine, Applied)
			v, g := c.view, c.access
			prefix := v.Selection.History
			writer := prefix
			event := Applied
			if mode == "proposed present" || mode == "signed successor" || mode == "received successor" {
				var err error
				writer, err = Record(v.Directory, writer, g.Proposed)
				if err != nil {
					t.Fatal(err)
				}
				event = Verified
			}
			active, calls := false, 0
			v.Reader, v.Selection.Peer = reviewReader(t, prefix.plan.Identity, func() time.Time {
				if active {
					calls++
					if calls == 2 {
						var err error
						writer, err = Record(v.Directory, writer, observe(writer, event))
						if err != nil {
							t.Fatal(err)
						}
					}
				}
				return time.Unix(c.next.at+10, 0)
			})
			active = true
			var data []byte
			var state AppendState
			var err error
			current := func() (RecoveredAppendAccess, error) { return g, nil }
			switch mode {
			case "ordinary":
				data, err = ReviewEvidence(v.Directory, v.Reader, v.Selection, g.ReviewAccess, v.Request, v.Trust, v.Capsule)
			case "incident":
				data, err = v.Read(func() (IncidentAccess, error) { return g.IncidentAccess, nil })
			case "previous only", "proposed present":
				state, err = v.InspectAcknowledgement(func() (RecoveryAccess, error) { return g.RecoveryAccess, nil })
			case "signed successor":
				data, err = v.ReviewRecoveredAppend(c.raw, current)
			case "received successor":
				v.Capsule = nil
				data, err = v.ReviewReceivedAppend(receivedFixture(t, c.view.Capsule), receivedFixture(t, c.raw), current)
			}
			if calls != 2 || err != ErrProjection || data != nil || state != "" {
				t.Fatal("late append released a stale result", calls, err)
			}
			if got, err := Recover(v.Directory, writer.plan, writer.approvalHash, writer.head); err != nil || got != writer {
				t.Fatal("refusal damaged the valid append", err)
			}
		})
	}
}

func TestIncidentReviewTransactionMetadata(t *testing.T) {
	for _, change := range []string{"symlink", "hard link", "directory time", "file time"} {
		t.Run(change, func(t *testing.T) {
			v, a := incidentReviewFixture(t, Block)
			root, err := os.OpenRoot(v.Directory.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			entry := slot(v.Selection.History.plan)
			// A link present at entry must stop the read before any grant.
			// Change only a timestamp during the final grant in the other cases.
			wantCalls := 0
			switch change {
			case "symlink":
				if err := root.Rename(entry, "saved"); err != nil {
					t.Fatal(err)
				}
				err = root.Symlink("saved", entry)
			case "hard link":
				err = root.Link(entry, "alias")
			case "directory time":
				entry, wantCalls = ".", 2
			case "file time":
				wantCalls = 2
			}
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			frame, err := v.Read(func() (IncidentAccess, error) {
				calls++
				if calls == 2 && wantCalls == 2 {
					stamp := time.Unix(testStart, 0)
					if err := root.Chtimes(entry, stamp, stamp); err != nil {
						t.Fatal(err)
					}
				}
				return a, nil
			})
			if calls != wantCalls || frame != nil || err != ErrProjection {
				t.Fatal("invalid log custody reached another lookup or display", calls, err)
			}
		})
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

func TestIncidentAcknowledgementRecovery(t *testing.T) {
	for _, kind := range []string{Block, Isolate, Quarantine} {
		t.Run(kind, func(t *testing.T) {
			r, a := incidentReviewFixture(t, kind, Applied)
			prefix := r.Selection.History
			grant := RecoveryAccess{IncidentAccess: a, Proposed: observe(prefix, Verified)}
			if data, err := json.Marshal(grant); err != nil || string(data) != "{}" {
				t.Fatal("diagnostic disclosed private evidence")
			}
			root, err := os.OpenRoot(r.Directory.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			name := slot(prefix.plan)
			read := func() []byte {
				t.Helper()
				data, err := root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			check := func(want AppendState) {
				t.Helper()
				before := read()
				for _, retained := range []Receipt{prefix, {}} {
					review := r
					review.Directory = privateDir(t, r.Directory.Name())
					review.Selection.History = retained
					calls := 0
					state, err := review.InspectAcknowledgement(func() (RecoveryAccess, error) {
						calls++
						return grant, nil
					})
					if err != nil || state != want || calls != 2 || !bytes.Equal(before, read()) {
						t.Fatal("incorrect or destructive append diagnosis", state, err)
					}
				}
			}
			check(PreviousOnly)
			missing := r
			missing.Selection.History = Receipt{}
			if raw, err := missing.Read(func() (IncidentAccess, error) { return a, nil }); err != ErrProjection || raw != nil {
				t.Fatal("ordinary review accepted a missing receipt")
			}
			before := read()
			interruptWriter(t, r.Directory, prefix, grant.Proposed.Event)
			check(ProposedPresent)
			if raw, err := r.Read(func() (IncidentAccess, error) { return a, nil }); err != ErrProjection || raw != nil {
				t.Fatal("ordinary review accepted an unacknowledged append")
			}
			// Simulate a restart with only the protected pins and proposal.
			r.Selection.History = Receipt{}
			full := read()
			for _, cut := range []int{len(before) + 1, (len(before) + len(full)) / 2, len(full) - 1} {
				if err := root.WriteFile(name, full[:cut], 0600); err != nil {
					t.Fatal(err)
				}
				state, err := r.InspectAcknowledgement(func() (RecoveryAccess, error) { return grant, nil })
				if err != ErrProjection || state != "" || !bytes.Equal(full[:cut], read()) {
					t.Fatal("torn append classified or modified", cut, err)
				}
			}
		})
	}
}

func TestIncidentAcknowledgementRejectsMismatchedEvidence(t *testing.T) {
	r, a := incidentReviewFixture(t, Quarantine)
	otherBasis := journalBasis(t)
	prefix := r.Selection.History
	grant := RecoveryAccess{IncidentAccess: a, Proposed: observe(prefix, Applied)}
	for _, present := range []bool{false, true} {
		boundary := "previous"
		if present {
			boundary = "appended"
			if _, err := Record(r.Directory, prefix, grant.Proposed); err != nil {
				t.Fatal(err)
			}
		}
		for name, change := range map[string]func(*IncidentReview, *RecoveryAccess){
			"plan":               func(_ *IncidentReview, g *RecoveryAccess) { g.PlanSHA256 = a.HeadSHA256 },
			"incident":           func(_ *IncidentReview, g *RecoveryAccess) { g.IncidentSHA256 = a.HeadSHA256 },
			"approval":           func(_ *IncidentReview, g *RecoveryAccess) { g.ApprovalSHA256 = a.HeadSHA256 },
			"capsule":            func(_ *IncidentReview, g *RecoveryAccess) { g.CapsuleSHA256 = a.HeadSHA256 },
			"head":               func(_ *IncidentReview, g *RecoveryAccess) { g.HeadSHA256 = a.PlanSHA256 },
			"disclosure":         func(_ *IncidentReview, g *RecoveryAccess) { g.Disclosure = WithCommitments },
			"peer":               func(_ *IncidentReview, g *RecoveryAccess) { g.PeerRevision++ },
			"expired grant":      func(_ *IncidentReview, g *RecoveryAccess) { g.ValidUntil = prefix.at + 10 },
			"future":             func(_ *IncidentReview, g *RecoveryAccess) { g.Proposed.At = prefix.at + 11 },
			"parent":             func(_ *IncidentReview, g *RecoveryAccess) { g.Proposed.PreviousSHA256 = a.PlanSHA256 },
			"unsafe":             func(_ *IncidentReview, g *RecoveryAccess) { g.Proposed.AccessPreserved = false },
			"wrong transition":   func(_ *IncidentReview, g *RecoveryAccess) { g.Proposed.Event = Verified },
			"signature":          func(v *IncidentReview, _ *RecoveryAccess) { v.Request.PlanSignature = nil },
			"approval signature": func(v *IncidentReview, _ *RecoveryAccess) { v.Request.ApprovalSignature = nil },
			"approver":           func(v *IncidentReview, _ *RecoveryAccess) { v.Request.Grant.Revoked = true },
			"inspection":         func(v *IncidentReview, _ *RecoveryAccess) { v.Request.Inspection.ObservedAt++ },
			"deadline":           func(v *IncidentReview, _ *RecoveryAccess) { v.Request.Grant.ValidUntil = testStart + 30 },
			"basis":              func(v *IncidentReview, _ *RecoveryAccess) { v.Basis = otherBasis },
			"missing decision":   func(v *IncidentReview, _ *RecoveryAccess) { v.Basis.Records = nil },
			"receipt": func(v *IncidentReview, _ *RecoveryAccess) {
				v.Selection.History = prefix
				v.Selection.History.at--
			},
		} {
			t.Run(boundary+"/"+name, func(t *testing.T) {
				view, g := r, grant
				view.Selection.History = Receipt{}
				change(&view, &g)
				if state, err := view.InspectAcknowledgement(func() (RecoveryAccess, error) { return g, nil }); err != ErrProjection || state != "" {
					t.Fatal("mismatched evidence released a diagnostic", state, err)
				}
			})
		}
	}
	// A valid alternative observation cannot explain the bytes already present.
	grant.Proposed.EvidenceSHA256 = fingerprint([]byte("other observation"))
	if state, err := r.InspectAcknowledgement(func() (RecoveryAccess, error) { return grant, nil }); err != ErrProjection || state != "" {
		t.Fatal("conflicting observation accepted", state, err)
	}
}

func TestIncidentAcknowledgementRequiresCurrentAccess(t *testing.T) {
	r, a := incidentReviewFixture(t, Isolate)
	previous := r.Selection.History
	grant := RecoveryAccess{IncidentAccess: a, Proposed: observe(previous, Applied)}
	if _, err := Record(r.Directory, previous, grant.Proposed); err != nil {
		t.Fatal(err)
	}
	if state, err := r.InspectAcknowledgement(nil); err != ErrProjection || state != "" {
		t.Fatal("missing recovery authority")
	}
	for _, change := range []string{"revoked", "proposal changed", "incident changed", "grant expired", "capsule expired", "capsule replaced", "peer refreshed"} {
		t.Run(change, func(t *testing.T) {
			view, g := r, grant
			view.Capsule = bytes.Clone(r.Capsule)
			now := previous.at + 10
			if change == "grant expired" {
				g.ValidUntil = now + 1
			}
			view.Reader, view.Selection.Peer = reviewReader(t, previous.plan.Identity, func() time.Time { return time.Unix(now, 0) })
			calls := 0
			state, err := view.InspectAcknowledgement(func() (RecoveryAccess, error) {
				calls++
				if calls == 1 {
					return g, nil
				}
				switch change {
				case "revoked":
					return g, ErrApproval
				case "proposal changed":
					g.Proposed.EvidenceSHA256 = a.HeadSHA256
				case "incident changed":
					g.IncidentSHA256 = a.HeadSHA256
				case "grant expired":
					now = g.ValidUntil
				case "capsule expired":
					now = view.Trust.Snapshot.FreshUntil
				case "capsule replaced":
					view.Capsule[0] ^= 1
				case "peer refreshed":
					if _, err := view.Reader.Refresh(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				return g, nil
			})
			if calls != 2 || err != ErrProjection || state != "" {
				t.Fatal("invalidated review released a diagnostic", state, err)
			}
		})
	}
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
