package integrity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
	"syswarden-core/observation"
)

type retainedFixture struct {
	files             *os.Root
	parent, directory *os.File
	policy            LocationPolicy
	custody           journal.CustodiedWindow
	first, last       RetainedAudit
	open              func() *journal.LocalCustody
}

func (f retainedFixture) review(t *testing.T) ReplacementAudit {
	t.Helper()
	result, err := f.policy.ReadReplacementAudit(f.parent, f.directory, f.custody, f.first, f.last)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (f retainedFixture) refuse(t *testing.T, want error) {
	t.Helper()
	result, err := f.policy.ReadReplacementAudit(f.parent, f.directory, f.custody, f.first, f.last)
	if err == nil || want != nil && !errors.Is(err, want) || !reflect.DeepEqual(result, ReplacementAudit{}) {
		t.Fatal("disputed history released a report or the wrong failure", err)
	}
}

// Use one enrolled journal key and rotate the independent operator. Reopen
// the private custody store after both synchronized commitments.
func retainedReplacement(t *testing.T) retainedFixture {
	t.Helper()
	return retainedReplacementUntil(t, 2, 0)
}

func retainedReplacementUntil(t *testing.T, lastSequence uint64, delay time.Duration) retainedFixture {
	t.Helper()
	files, parent, chain, scope := enrollChain(t, "group", "settings", "approved")
	p := inspectPolicy(t, files, chain, scope)
	_, directory := auditDirectory(t)
	_, anchors := auditDirectory(t)
	_, backend := auditDirectory(t)
	key := replacementKey(0x41)
	start := contracts.JournalCheckpointAnchor{Cursor: auditFixtureCursor(), NextSequence: 1, PreviousSHA256: strings.Repeat("0", 64)}
	enrollment := journal.CustodyEnrollment{
		Initial: start, Authority: contracts.JournalCheckpointAuthority{
			Identity: start.Cursor.Identity, JournalID: start.Cursor.JournalID, KeyID: "journal.fixture",
			PublicKey: key.Public().(ed25519.PublicKey), FirstSequence: 1, LastSequence: lastSequence,
		},
	}
	store, err := journal.CreateAnchorStore(anchors, start)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(store.Close(), journal.BootstrapLocalCustody(backend, enrollment)); err != nil {
		t.Fatal(err)
	}
	open := func() *journal.LocalCustody {
		b, err := journal.OpenLocalCustody(backend, enrollment, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return b
	}
	b := open()
	before, err := InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16}
	var retained [2]RetainedAudit
	for i, name := range []string{auditSegmentName, "segment-1123456789abcdef0123456789abcdef.swj"} {
		var log *journal.Segment
		if i == 0 {
			log, err = journal.CreateSegment(directory, name, start.Cursor, limits)
		} else {
			log, err = journal.CreateNextSegment(t.Context(), directory, name, []journal.RetainedSegment{retained[0].Segment}, limits)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = log.Close() })
		record, inputs, end := retainedScans(t, files, parent, p, log, start.Cursor, authorityFor(scope, now), before, &now, delay)
		m := &monitorFixture{approvalFixture: &approvalFixture{log: log, now: now}, record: record}
		pub := publishAuditWithTrust(t, m, contracts.JournalCheckpointContext{Anchor: start, Authority: enrollment.Authority}, end, inputs, key)
		if err = log.Close(); err != nil {
			t.Fatal(err)
		}
		start, err = journal.CommitCustodiedPublication(b, anchors, directory, name, limits)
		if err != nil || start != pub.Trust.ExpectedNext {
			t.Fatal("failed to commit retained publication", err)
		}
		before = record.Expected
		retained[i] = RetainedAudit{Segment: journal.RetainedSegment{Name: name, Trust: pub.Trust}, Approval: record, Comparisons: inputs}
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	return retainedFixture{files, parent, directory, p, journal.CustodiedWindow{Custody: open(), AnchorDirectory: anchors}, retained[0], retained[1], open}
}

func retainedScans(t *testing.T, files *os.Root, parent *os.File, p LocationPolicy, log *journal.Segment, start contracts.JournalCursor, auth Authority, before Head, now *time.Time, delay time.Duration) (BaselineRecord, []AuditComparison, contracts.JournalCursor) {
	t.Helper()
	operator := fixtureKey()
	if before.Generation > 0 {
		operator = replacementKey(0x42)
		auth.KeyID, auth.PublicKey = "rotated.fixture", operator.Public().(ed25519.PublicKey)
	}
	s, err := p.NewSession(parent, auth, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.session.state.now = func() time.Time { return *now }
	doc, err := s.Propose(t.Context(), auth)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := SigningMessage(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(operator, msg)
	head, err := s.Approve(t.Context(), doc, sig, auth)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	record := BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head}
	monitor, err := p.NewMonitor(parent, record, log, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = monitor.Close() }()
	monitor.state.now = func() time.Time { return *now }
	if before.Generation > 0 {
		*now = now.Add(delay)
	}
	f := &monitorFixture{approvalFixture: &approvalFixture{now: *now}, record: record, m: monitor}
	first := f.scan(t, nil)
	inputs := []AuditComparison{{Sequence: first.Cursor.NextSequence - 1, Files: first.PrivateFiles()}}
	if before.Generation > 0 {
		return record, inputs, first.Cursor
	}
	// Suppress the notification and let the next scheduled scan find drift.
	captureWrite(t, files, "group/settings/approved/example.conf", []byte("synthetic package change"))
	f.hints(t, Hints{}, nil)
	*now, f.now = first.NextScan, first.NextScan
	drift := f.scan(t, nil)
	proof := packageFixture(t, auth.Scope, head, drift.ObservationSHA256, *now, "rpm")
	f.hints(t, Hints{Dirty: true}, nil)
	again := f.scan(t, proof)
	inputs = append(inputs,
		AuditComparison{Sequence: drift.Cursor.NextSequence - 1, Files: drift.PrivateFiles()},
		AuditComparison{Sequence: again.Cursor.NextSequence - 1, Files: again.PrivateFiles(), Package: proof},
	)
	f.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := monitor.Reconcile(ctx, head, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete || !gap.Hints.Overflow {
		t.Fatal("missing cancellation after queue overflow", err)
	}
	return record, inputs, gap.Cursor
}

// Make a deterministic change after local custody has closed.
type afterCustody struct {
	journal.RestartCustody
	run func()
}

type afterLease struct {
	journal.RestartLease
	run func()
}

func (b afterCustody) Acquire() (journal.RestartLease, error) {
	lease, err := b.RestartCustody.Acquire()
	if err != nil {
		return lease, err
	}
	return afterLease{lease, b.run}, nil
}

func (l afterLease) Close() error {
	err := l.RestartLease.Close()
	l.run()
	return err
}

func TestRetainedReplacementBindsEnrolledLocation(t *testing.T) {
	f := retainedReplacement(t)
	f.review(t)
	detached := f
	detached.custody.Custody = afterCustody{f.custody.Custody, func() { substituteAncestor(t, f.files) }}
	detached.refuse(t, ErrCaptureChanged)
	f.refuse(t, ErrCaptureScope)
	if data, err := f.files.ReadFile("group/unrelated"); err != nil || string(data) != "preserve" {
		t.Fatal("review changed unrelated configuration", err)
	}
	if err := f.files.Rename("group/settings", "retained/settings"); err != nil {
		t.Fatal(err)
	}
	if err := f.files.Rename("group", "other"); err != nil {
		t.Fatal(err)
	}
	if err := f.files.Rename("retained", "group"); err != nil {
		t.Fatal(err)
	}
	f.review(t)
}

func TestRetainedReplacementReplaysLostNotifications(t *testing.T) {
	f := retainedReplacement(t)
	got := f.review(t)
	old, next := got.Reports()
	if old.Generation != 1 || old.Drifts != 2 || old.Attributed != 1 || !slices.Equal(old.Scans, []ScanReport{
		{Sequence: 4, Complete: true, Stale: true}, {Sequence: 5, Complete: true}, {Sequence: 6, Complete: true},
		{Sequence: 10, Overflow: true, Invalidated: true, ScanOnly: true},
	}) || next.Generation != 2 || next.Drifts != 0 || !slices.Equal(next.Scans, []ScanReport{{Sequence: 14, Complete: true, Stale: true}}) {
		t.Fatal("reopened replacement lost warning or drift")
	}
	bad := f
	bad.first.Comparisons = bad.first.Comparisons[:2]
	bad.refuse(t, ErrAudit)
	bad = f
	bad.last.Segment.Trust.MaxFrames--
	bad.refuse(t, ErrAudit)
	// Removing a valid witness during custody would silently lower the count.
	bad = f
	bad.first.Comparisons = slices.Clone(f.first.Comparisons)
	bad.custody.Custody = afterCustody{f.custody.Custody, func() { bad.first.Comparisons[2].Package = nil }}
	bad.refuse(t, ErrAudit)
	if bad.first.Comparisons[2].Package != nil {
		t.Fatal("witness change was not exercised")
	}
	if !reflect.DeepEqual(f.review(t), got) {
		t.Fatal("failed read changed the original review")
	}
}

func TestRetainedReplacementCoverageUsesBothBoundaries(t *testing.T) {
	f := retainedReplacement(t)
	review := f.review(t)
	previous := PublicationAssessment{Start: f.first.Segment.Trust.Source.Anchor, End: f.first.Segment.Trust.ExpectedNext,
		Assessment: observation.Assess(observation.Request{}, observation.NativeSources{
			Logs: observation.NativeUnknown, Audit: observation.NativeUnavailable, Filtering: observation.NativeObserved,
			Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
		})}
	next := PublicationAssessment{Start: previous.End, End: f.last.Segment.Trust.ExpectedNext,
		Assessment: observation.Assessment{
			Disposition: observation.Deferred, ReducedCoverage: true,
			Capabilities: observation.CapabilitiesMatched, Metadata: observation.BTFMatched,
			Native: observation.NativeSources{
				Logs: observation.NativeObserved, Audit: observation.NativeObserved, Filtering: observation.NativeDegraded,
				Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
			},
		},
	}
	want := [2]GenerationCoverage{{1, observation.NotRequested, previous.Assessment.Native}, {2, observation.Deferred, next.Assessment.Native}}
	want[0].Native.Notifications, want[0].Native.Reconciliation = observation.NativeDegraded, observation.NativeDegraded
	want[1].Native.Reconciliation = observation.NativeDegraded
	if got, ok := review.CoverageByGeneration(previous, next); !ok || got != want {
		t.Fatal("different assessments or gaps were conflated")
	}
	for _, input := range []any{previous, next, want[0], want[1], f.first, f.last, review} {
		if raw, err := json.Marshal(input); err != nil || !bytes.Equal(raw, []byte("{}")) {
			t.Fatal("private review leaked into JSON")
		}
	}
	refuse := func(first, last PublicationAssessment) {
		t.Helper()
		if got, ok := review.CoverageByGeneration(first, last); ok || got != ([2]GenerationCoverage{}) {
			t.Fatal("unbound assessment released coverage")
		}
	}
	refuse(next, previous)
	refuse(previous, PublicationAssessment{})
	changed := previous
	changed.Start.Cursor.Identity.Epoch = "other.fixture"
	refuse(changed, next)
	changed = next
	changed.End.PreviousSHA256 = fingerprint([]byte("alternate checkpoint"))
	refuse(previous, changed)
	changed = next
	changed.Assessment.ReducedCoverage = false
	refuse(previous, changed)
}

func TestRetainedReplacementRefusesUnboundedOrChangedInputs(t *testing.T) {
	f := retainedReplacement(t)
	for _, change := range []func(*RetainedAudit){
		func(p *RetainedAudit) { p.Approval.Signature = nil },
		func(p *RetainedAudit) { p.Segment.Trust.MaxFrames = contracts.MaxJournalScanFrames + 1 },
		func(p *RetainedAudit) { p.Segment.Trust.MaxBytes = contracts.MaxJournalScanBytes + 1 },
		func(p *RetainedAudit) { p.Comparisons = make([]AuditComparison, MaxAuditScans+1) },
		func(p *RetainedAudit) { p.Comparisons[0].Files = make([]File, MaxFiles+1) },
		func(p *RetainedAudit) { p.Comparisons[2].Package.Document = make([]byte, MaxPackageStatementBytes+1) },
	} {
		bad := f
		input, err := f.first.snapshot()
		if err != nil {
			t.Fatal(err)
		}
		change(&input)
		bad.first = input
		bad.custody.Custody = afterCustody{f.custody.Custody, func() { t.Fatal("unbounded input reached custody") }}
		bad.refuse(t, nil)
	}
	wider := f.first
	wider.Segment.Trust.MaxFrames = contracts.MaxJournalScanFrames
	wider.Segment.Trust.MaxBytes = contracts.MaxJournalScanBytes
	capped := wider.boundedSegment()
	if capped.Trust.MaxFrames != maxAuditFrames || capped.Trust.MaxBytes != maxAuditFrames*(32<<10) {
		t.Fatal("reading private input lost the scan budget")
	}
	bad := f
	bad.policy.Chain = slices.Clone(f.policy.Chain)
	bad.custody.Custody = afterCustody{f.custody.Custody, func() { bad.policy.Chain[0].Name = "changed" }}
	bad.refuse(t, ErrAudit)
	f.review(t)
}

func TestRetainedNativeCoverageSeparatesRestartGaps(t *testing.T) {
	f := retainedReplacementUntil(t, 4, time.Minute)
	plan := f.restartPlan()
	at := f.review(t).RestartPosition().notBefore.Add(ScanInterval)
	run := f.restartWithPlan(t, plan)
	run.now = at
	run.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := run.m.Reconcile(ctx, plan.Current, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete || !gap.Hints.Overflow {
		t.Fatal("missing interrupted stream", err)
	}
	f.commitRestart(t, &plan, run, gap.Cursor)
	run = f.restartWithPlan(t, plan)
	run.now = at.Add(ScanInterval)
	match := run.scan(t, nil)
	f.commitRestart(t, &plan, run, match.Cursor, retainedComparison(match, nil))
	review := f.readHistory(t, plan)
	var inputs []PublicationAssessment
	var want []GenerationCoverage
	for i, entry := range plan.History {
		sources := observation.NativeSources{
			Logs: observation.NativeObserved, Audit: observation.NativeUnknown, Filtering: observation.NativeObserved,
			Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
		}
		a := observation.Assess(observation.Request{}, sources)
		if i == 2 {
			sources.Logs, sources.Filtering = observation.NativeUnavailable, observation.NativeDegraded
			a = observation.Assessment{Disposition: observation.Deferred, ReducedCoverage: true,
				Capabilities: observation.CapabilitiesMissing, Metadata: observation.BTFUnavailable, Native: sources}
		}
		inputs = append(inputs, PublicationAssessment{Start: entry.Trust.Source.Anchor, End: entry.Trust.ExpectedNext, Assessment: a})
		sources.Reconciliation = observation.NativeDegraded
		if i == 0 || i == 2 {
			sources.Notifications = observation.NativeDegraded
		}
		generation := plan.Replacement.Approval.Expected.Generation
		if i == 0 {
			generation = plan.Previous.Approval.Expected.Generation
		}
		want = append(want, GenerationCoverage{generation, a.Disposition, sources})
	}
	got, ok := review.CoverageByPublication(inputs)
	if !ok || !slices.Equal(got, want) {
		t.Fatal("restart blended a source gap with a later healthy watch")
	}
	clear(got)
	for _, invalid := range [][]PublicationAssessment{
		nil, inputs[:3], {inputs[0], inputs[1], inputs[3], inputs[2]}, {inputs[0], inputs[1], inputs[2], inputs[2]},
	} {
		if rows, ok := review.CoverageByPublication(invalid); ok || rows != nil {
			t.Fatal("incomplete or reordered assessments released coverage")
		}
	}
	for _, change := range []func(*PublicationAssessment){
		func(a *PublicationAssessment) { a.Start.Cursor.Identity.Epoch = "other.fixture" },
		func(a *PublicationAssessment) { a.End.PreviousSHA256 = fingerprint([]byte("alternate checkpoint")) },
		func(a *PublicationAssessment) { a.Assessment.ReducedCoverage = false },
	} {
		bad := slices.Clone(inputs)
		change(&bad[3])
		if rows, ok := review.CoverageByPublication(bad); ok || rows != nil {
			t.Fatal("disputed final assessment released a prefix")
		}
	}
	if rows, ok := review.CoverageByPublication(inputs); !ok || !slices.Equal(rows, want) {
		t.Fatal("edited display or failed review erased prior warnings")
	}
}
