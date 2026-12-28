package incident

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/journal"
	"syswarden-core/observation"
)

type replacementFixture struct {
	parent *os.File
	files  *os.Root
	policy integrity.LocationPolicy
	proofs []proofExample
	points []IntegrityPoint
	grant  IntegrityReplacementGrant
}

func replacementOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Use separate synthetic checkpoint signers. Sign the actual frozen
// publications, including the predecessor checkpoint of the second one.
func sealGeneration(t *testing.T, log *journal.Segment, anchor v5.JournalCheckpointAnchor, end v5.JournalCursor) (v5.JournalExportContext, []journalEntry) {
	t.Helper()
	frozen, err := log.Freeze(end)
	replacementOK(t, err)
	pub, key, err := ed25519.GenerateKey(nil)
	replacementOK(t, err)
	seq := strconv.FormatUint(anchor.NextSequence, 10)
	trust := v5.JournalCheckpointContext{
		Anchor: anchor,
		Authority: v5.JournalCheckpointAuthority{
			JournalID: end.JournalID, Identity: end.Identity, KeyID: "journal.fixture." + seq,
			PublicKey: pub, FirstSequence: anchor.NextSequence, LastSequence: anchor.NextSequence,
		},
	}
	position := func(c v5.JournalCursor) v5.JournalPosition {
		return v5.JournalPosition{NextSequence: strconv.FormatUint(c.NextSequence, 10), PreviousSHA256: c.PreviousSHA256}
	}
	cp := v5.JournalCheckpoint{
		Schema: v5.JournalCheckpointSchema, CheckpointID: "checkpoint.fixture." + seq, Sequence: seq,
		KeyID: trust.Authority.KeyID, JournalID: end.JournalID, Identity: end.Identity,
		PreviousCheckpointSHA256: anchor.PreviousSHA256, Start: position(frozen.Start), End: position(end),
		SegmentBytes: strconv.Itoa(frozen.Bytes), RecordedAt: time.Now().UTC().Format(time.RFC3339Nano), ClockQuality: "unknown",
	}
	raw, err := v5.EncodeJournalCheckpoint(cp)
	replacementOK(t, err)
	msg, err := v5.JournalCheckpointSigningMessage(cp)
	replacementOK(t, err)
	sig := ed25519.Sign(key, msg)
	published, err := log.PublishCheckpoint(raw, sig, trust)
	replacementOK(t, err)
	replacementOK(t, log.Close())
	entries, err := readSegment(Segment{Data: frozen.Data, Checkpoint: raw, Signature: sig, Context: trust, Expected: published.Next}, end.Identity)
	replacementOK(t, err)
	return v5.JournalExportContext{Source: trust, ExpectedNext: published.Next, MaxBytes: frozen.Bytes, MaxFrames: frozen.Frames}, entries
}

func newReplacementFixture(t *testing.T) replacementFixture {
	t.Helper()
	f := replacementFixture{parent: reviewDirectory(t)}
	f.files = fixtureRoot(t, f.parent)
	replacementOK(t, f.files.Mkdir("group", 0700))
	replacementOK(t, f.files.Mkdir("group/approved", 0700))
	replacementOK(t, f.files.WriteFile("group/approved/sample.conf", []byte("before"), 0600))
	const rootID = "root.fixture"
	enroll := func(name string) integrity.Root {
		t.Helper()
		dir, err := f.files.Open(name)
		replacementOK(t, err)
		id, err := integrity.InspectRoot(dir)
		replacementOK(t, err)
		attrs, err := integrity.InspectDirectoryAttributes(dir, id)
		replacementOK(t, err)
		replacementOK(t, dir.Close())
		f.policy.XAttrsSHA256 = append(f.policy.XAttrsSHA256, attrs)
		return id
	}
	f.policy.Chain = integrity.LocationChain{
		{Parent: enroll("."), Name: "group", RootID: rootID},
		{Parent: enroll("group"), Name: "approved", RootID: rootID},
	}
	anchor := replaySegmentFixture(t).Context.Anchor
	scope := integrity.Scope{Identity: anchor.Cursor.Identity, RootID: rootID, Root: enroll("group/approved"), Paths: []string{"sample.conf"}}
	before, err := integrity.InitialHead(scope)
	replacementOK(t, err)
	for i := range 2 {
		fixture := reviewFixture{dir: reviewDirectory(t)}
		log, err := journal.CreateSegment(fixture.dir, reviewSegmentName, anchor.Cursor, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16})
		replacementOK(t, err)
		t.Cleanup(func() { _ = log.Close() })
		pub, signer, err := ed25519.GenerateKey(nil)
		replacementOK(t, err)
		now := time.Now().UTC()
		auth := integrity.Authority{Scope: scope, OperatorID: "operator.fixture", KeyID: "operator.fixture." + strconv.Itoa(i), PublicKey: pub,
			FirstGeneration: before.Generation + 1, LastGeneration: before.Generation + 1, From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
		session, err := f.policy.NewSession(f.parent, auth, before, log, anchor.Cursor)
		replacementOK(t, err)
		t.Cleanup(func() { _ = session.Close() })
		doc, err := session.Propose(t.Context(), auth)
		replacementOK(t, err)
		msg, err := integrity.SigningMessage(doc)
		replacementOK(t, err)
		signature := ed25519.Sign(signer, msg)
		head, err := session.Approve(t.Context(), doc, signature, auth)
		replacementOK(t, err)
		replacementOK(t, session.Close())
		_, cursor, err := session.Current()
		replacementOK(t, err)
		approved := integrity.BaselineRecord{Document: doc, Signature: signature, Authority: auth, Before: before, Expected: head}

		var scans []integrity.Observation
		observe := func() integrity.Monitor {
			t.Helper()
			m, err := f.policy.NewMonitor(f.parent, approved, log, cursor)
			replacementOK(t, err)
			t.Cleanup(func() { _ = m.Close() })
			scan, err := m.Reconcile(t.Context(), head, nil)
			replacementOK(t, err)
			if !scan.Complete || !scan.Stale || scan.ScanOnly {
				t.Fatal("expected a complete first reconciliation")
			}
			cursor = scan.Cursor
			scans = append(scans, scan)
			return m
		}
		m := observe()
		if i == 0 {
			replacementOK(t, f.files.Rename("group", "retained"))
			gap, err := m.Poll(t.Context(), head, nil)
			if !errors.Is(err, integrity.ErrCaptureChanged) || gap.Complete || gap.PrivateFiles() != nil {
				t.Fatal("lost ancestor produced a usable comparison", err)
			}
			replacementOK(t, m.Close())
			cursor = gap.Cursor
			replacementOK(t, f.files.Rename("retained", "group"))
			replacementOK(t, f.files.WriteFile("group/approved/sample.conf", []byte("after"), 0600))
			m = observe()
		}
		replacementOK(t, m.Close())
		trust, entries := sealGeneration(t, log, anchor, cursor)
		fixture.plan.Trust = trust
		for _, scan := range scans {
			fixture.evidence = IntegrityEvidence{Approval: approved, Files: scan.PrivateFiles()}
			index := scan.Cursor.NextSequence - anchor.Cursor.NextSequence - 1
			point := fixture.selectReviewEvent(t, entries[1].Ref, entries[index].Ref)
			f.proofs = append(f.proofs, newProofExample(t, point))
		}
		native := observation.NativeSources{Logs: observation.NativeUnknown, Audit: observation.NativeUnavailable,
			Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved, Filtering: observation.NativeObserved}
		f.grant.Assessments[i] = integrity.PublicationAssessment{Start: anchor, End: trust.ExpectedNext,
			Assessment: observation.Assess(observation.Request{}, native)}
		before, anchor = head, trust.ExpectedNext
	}
	f.grant.AllowReplacement = true
	points, grant := historySelection(f.proofs...)
	f.points, f.grant.Pages = points, grant.Pages
	return f
}

func (f replacementFixture) read() (IntegrityReplacement, error) {
	return ReviewIntegrityReplacement(f.parent, f.policy, f.points, func() (IntegrityReplacementGrant, error) { return f.grant, nil })
}

func (f replacementFixture) refuse(t *testing.T, resolve func() (IntegrityReplacementGrant, error)) {
	t.Helper()
	if resolve == nil {
		resolve = func() (IntegrityReplacementGrant, error) { return f.grant, nil }
	}
	out, err := ReviewIntegrityReplacement(f.parent, f.policy, f.points, resolve)
	if err != ErrIntegrityRead || !reflect.DeepEqual(out, IntegrityReplacement{}) {
		t.Fatal("unverified replacement released a partial review")
	}
}

func TestIntegrityReplacementLocation(t *testing.T) {
	f := newReplacementFixture(t)
	calls := 0
	out, err := ReviewIntegrityReplacement(f.parent, f.policy, f.points, func() (IntegrityReplacementGrant, error) {
		calls++
		return f.grant, nil
	})
	replacementOK(t, err)
	if out.Previous.Report.Generation != 1 || out.Replacement.Report.Generation != 2 || calls < 3 {
		t.Fatal("missing separate approval or grant refresh")
	}
	for _, stage := range []int{1, calls / 2, calls} {
		n := 0
		f.refuse(t, func() (IntegrityReplacementGrant, error) {
			n++
			if n == stage {
				// Keep the signed leaf and the same visible path under a different parent.
				replacementOK(t, f.files.Rename("group", "retained"))
				replacementOK(t, f.files.Mkdir("group", 0700))
				replacementOK(t, f.files.Rename("retained/approved", "group/approved"))
			}
			return f.grant, nil
		})
		if n != stage {
			t.Fatal("continued after losing the enrolled ancestor")
		}
		replacementOK(t, f.files.Rename("group/approved", "retained/approved"))
		replacementOK(t, f.files.Remove("group"))
		replacementOK(t, f.files.Rename("retained", "group"))
	}
	replacementOK(t, f.files.Rename("group", "retained"))
	replacementOK(t, f.files.Symlink("retained", "group"))
	f.refuse(t, nil)
	replacementOK(t, f.files.Remove("group"))
	replacementOK(t, f.files.Rename("retained", "group"))
	again, err := f.read()
	if err != nil || !reflect.DeepEqual(out, again) {
		t.Fatal("restoring the enrolled chain changed the separate review", err)
	}
	// A callback cannot repair an earlier failed check by restoring its
	// borrowed policy digest before it returns.
	scope := f.points[0].Publication.Evidence.Approval.Authority.Scope
	err = f.policy.ReviewLocation(f.parent, scope, func(check func() error) error {
		pin := f.policy.XAttrsSHA256[0]
		f.policy.XAttrsSHA256[0] = proofSHA256(nil)
		if !errors.Is(check(), integrity.ErrCaptureChanged) {
			t.Fatal("lost the independent directory attribute binding")
		}
		f.policy.XAttrsSHA256[0] = pin
		return nil
	})
	if !errors.Is(err, integrity.ErrCaptureChanged) {
		t.Fatal("restored attributes cleared an earlier failure")
	}
	f.points[2].Publication.Evidence.Approval.Before.RecordSHA256 = proofSHA256(nil)
	f.refuse(t, nil)
}

func TestIntegrityReplacementReconciliation(t *testing.T) {
	f := newReplacementFixture(t)
	out, err := f.read()
	replacementOK(t, err)
	old, next := out.Previous, out.Replacement
	if old.Report.Drifts != 1 || old.Report.Attributed != 0 || !slices.Equal(old.Report.Scans, []integrity.ScanReport{
		{Sequence: 4, Complete: true, Stale: true}, {Sequence: 7, Stale: true, Invalidated: true},
		{Sequence: 9, Complete: true, Stale: true},
	}) || len(old.Reviews) != 2 || old.Reviews[1].Content != 1 || old.Reviews[1].Manager != "unknown" ||
		next.Report.Drifts != 0 || !slices.Equal(next.Report.Scans, []integrity.ScanReport{{Sequence: 13, Complete: true, Stale: true}}) ||
		len(next.Reviews) != 1 || next.Reviews[0].Changed != 0 {
		t.Fatal("a replacement concealed a missed comparison or previous drift")
	}
	// A valid proof for either complete comparison alone cannot cover the
	// previous publication. Preserve its interruption without inventing rows.
	for i := range 2 {
		short := f
		short.points = slices.Delete(slices.Clone(f.points), i, i+1)
		short.grant.Pages = slices.Delete(slices.Clone(f.grant.Pages), i, i+1)
		short.refuse(t, nil)
	}
	f.points[1].Publication.Evidence.Files = f.points[0].Publication.Evidence.Files
	f.refuse(t, nil)
}

func TestIntegrityReplacementIncident(t *testing.T) {
	f := newReplacementFixture(t)
	f.grant.Pages[1].ValidUntil = f.grant.Pages[1].Permit.Now.Unix() + 6
	out, err := f.read()
	replacementOK(t, err)
	reviews := slices.Concat(out.Previous.Reviews, out.Replacement.Reviews)
	if len(reviews) != 3 || out.Until != f.grant.Pages[1].ValidUntil {
		t.Fatal("incorrect incident selection or display deadline")
	}
	for i, r := range reviews {
		private, err := f.proofs[i].verify()
		replacementOK(t, err)
		frame, err := v5.EncodeIntegrityReview(r)
		if err != nil || !bytes.Equal(frame, private.Frame) || r.IncidentSHA256 != reviews[0].IncidentSHA256 ||
			r.Contradicting != 1 || r.MissingSources != 1 || r.MissingClaims != 1 || r.Hypotheses != 1 ||
			(i < 2) != (r.Incomplete == 1) {
			t.Fatal("incident changed across authorized readers", err)
		}
	}
	if got, err := ReviewIntegrityHistory(f.points, func() (IntegrityHistoryGrant, error) {
		return IntegrityHistoryGrant{AllowHistory: true, Pages: f.grant.Pages}, nil
	}); err != ErrIntegrityRead || !reflect.DeepEqual(got, IntegrityHistory{}) {
		t.Fatal("ordinary history crossed an approval boundary")
	}
	// An authentic page for the same scan and another incident must
	// remain separate even when every displayed count is unchanged.
	last := f.proofs[2].publication
	var other Input
	for _, data := range last.Evidence.Claims {
		claim, err := v5.DecodeIncidentRelation(data)
		replacementOK(t, err)
		claim.IncidentID = "incident.different"
		addReplayClaim(t, &other, claim)
	}
	last.Evidence.Claims = other.Claims
	last.Plan.Expected = append(other.Expected, Pin{
		IncidentID: "incident.different", RelationID: last.Plan.Expected[2].RelationID,
		SHA256: proofSHA256([]byte("withheld fixture")),
	})
	selection, err := last.Plan.SelectionSHA256()
	replacementOK(t, err)
	now := time.Now().UTC()
	different := newProofExample(t, reviewFixture{
		dir: last.Directory, evidence: last.Evidence, plan: last.Plan,
		access: IntegrityAccess{Authorized: true, SelectionSHA256: selection, Now: now, ValidUntil: now.Add(time.Minute)},
	})
	if frame, err := different.verify(); err != nil || frame.Frame == nil {
		t.Fatal("separate incident was invalid", err)
	}
	mixed := f
	points, grant := historySelection(f.proofs[0], f.proofs[1], different)
	mixed.points, mixed.grant.Pages = points, grant.Pages
	mixed.refuse(t, nil)
	f.grant.AllowReplacement = false
	f.refuse(t, nil)
	f.grant.AllowReplacement = true
	f.points[0], f.points[1] = f.points[1], f.points[0]
	f.grant.Pages[0], f.grant.Pages[1] = f.grant.Pages[1], f.grant.Pages[0]
	f.refuse(t, nil)
}

func TestIntegrityReplacementCoverage(t *testing.T) {
	f := newReplacementFixture(t)
	a := &f.grant.Assessments[1].Assessment
	a.Disposition, a.Capabilities, a.Metadata = observation.Deferred, observation.CapabilitiesMatched, observation.BTFMatched
	a.Native.Audit = observation.NativeObserved
	got, err := f.read()
	replacementOK(t, err)
	old, next := got.Previous.Coverage, got.Replacement.Coverage
	if !old.ReducedCoverage || !next.ReducedCoverage || old.Disposition != observation.NotRequested || next.Disposition != observation.Deferred ||
		old.Native.Audit != observation.NativeUnavailable || next.Native.Audit != observation.NativeObserved ||
		old.Native.Notifications != observation.NativeDegraded || next.Native.Notifications != observation.NativeObserved ||
		old.Native.Reconciliation != observation.NativeDegraded || next.Native.Reconciliation != observation.NativeDegraded ||
		old.Native.Filtering != observation.NativeObserved || next.Native.Logs != observation.NativeUnknown {
		t.Fatal("optional diagnostic or clean replacement changed previous coverage")
	}
	changed := f
	changed.grant.Assessments[0].End = changed.grant.Assessments[1].End
	changed.refuse(t, nil)
	changed = f
	changed.grant.Assessments[1].Assessment.ReducedCoverage = false
	changed.refuse(t, nil)
	calls := 0
	f.refuse(t, func() (IntegrityReplacementGrant, error) {
		calls++
		if calls == 2 {
			a.Native.Audit = observation.NativeUnknown
		}
		return f.grant, nil
	})
	if calls != 2 {
		t.Fatal("continued after changed assessment")
	}
}

func TestIntegrityReplacementDisclosure(t *testing.T) {
	f := newReplacementFixture(t)
	calls := 0
	out, err := ReviewIntegrityReplacement(f.parent, f.policy, f.points, func() (IntegrityReplacementGrant, error) {
		calls++
		return f.grant, nil
	})
	replacementOK(t, err)
	for _, sensitive := range []any{out, out.Previous, out.Replacement, f.grant} {
		raw, err := json.Marshal(sensitive)
		if err != nil || string(raw) != "{}" {
			t.Fatal("serialized a private replacement review")
		}
	}
	for _, p := range f.proofs {
		report, err := capsule.VerifyIntegrity(p.wire, p.grant.Expected, p.trust, p.grant.Now.Unix())
		if err != nil || !report.Authentic || !report.Redacted {
			t.Fatal("redacted statement failed offline verification", err)
		}
		for _, other := range f.proofs {
			for _, secret := range [][]byte{other.signer.Seed(), other.publication.Evidence.Approval.Document,
				other.publication.Evidence.Claims[0], []byte("sample.conf"), []byte(other.publication.Plan.BaselineSHA256)} {
				if bytes.Contains(p.wire, secret) {
					t.Fatal("private evidence in a redacted statement")
				}
			}
		}
	}
	n := 0
	f.refuse(t, func() (IntegrityReplacementGrant, error) {
		n++
		g := f.grant
		g.AllowReplacement = n < calls
		return g, nil
	})
	if n != calls {
		t.Fatal("missing final authority check")
	}

	// Even an identical checkpoint replacement at the final lookup
	// invalidates the combined disclosure.
	n = 0
	f.refuse(t, func() (IntegrityReplacementGrant, error) {
		n++
		if n == calls {
			replacePublicationFile(t, f.points[0].Publication.Directory, reviewSegmentName+".checkpoint")
		}
		return f.grant, nil
	})
	if _, err := f.read(); err != nil {
		t.Fatal("fresh review could not authenticate identical checkpoint bytes", err)
	}

	// A leaf from the old publication signs the trust snapshot for the
	// replacement. Both proofs still verify separately under their own pins.
	last := f.proofs[2]
	root := f.proofs[0].signer
	last.trust.Root = root.Public().(ed25519.PublicKey)
	msg, err := capsule.IntegritySnapshotSigningMessage(last.trust.Snapshot)
	replacementOK(t, err)
	last.trust.Signature = ed25519.Sign(root, msg)
	last.grant.RootSHA256 = proofSHA256(last.trust.Root)
	_, err = last.verify()
	replacementOK(t, err)
	f.points[2].Trust = last.trust
	f.grant.Pages[2].Permit.RootSHA256 = last.grant.RootSHA256
	f.refuse(t, nil)
}
