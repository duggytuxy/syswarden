package incident

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/journal"
)

const reviewSegmentName = "segment-0123456789abcdef0123456789abcdef.swj"

type reviewFixture struct {
	dir      *os.File
	access   IntegrityAccess
	plan     IntegrityPlan
	evidence IntegrityEvidence
	changes  []integrity.Change
}

func reviewDirectory(t *testing.T) *os.File {
	t.Helper()
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := dir.Chmod(0700); err != nil { // #nosec G302 -- [0700] This mode allows private fixture creation and matches the exact journal directory mode used during incident review.
		t.Fatal(err)
	}
	return dir
}

func approvedFixture(t *testing.T, root *os.File, log *journal.Segment, start v5.JournalCursor) (integrity.BaselineRecord, v5.JournalCursor) {
	t.Helper()
	id, err := integrity.InspectRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope := integrity.Scope{Identity: start.Identity, RootID: "root.private", Root: id, Paths: []string{"private.conf"}}
	a := integrity.Authority{Scope: scope, OperatorID: "operator.private", KeyID: "key.private", PublicKey: pub,
		FirstGeneration: 1, LastGeneration: 1, From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
	before, err := integrity.InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	session, err := integrity.NewSession(a, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := session.Propose(t.Context(), root, a)
	if err != nil {
		t.Fatal(err)
	}
	message, err := integrity.SigningMessage(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, message)
	head, err := session.Approve(t.Context(), root, doc, sig, a)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := session.Current()
	if err != nil {
		t.Fatal(err)
	}
	return integrity.BaselineRecord{Document: doc, Signature: sig, Authority: a, Before: before, Expected: head}, cursor
}

func publishedReviewFixture(t *testing.T) reviewFixture {
	t.Helper()
	f := publishedChangeFixture(t, func(filename string) error {
		return os.WriteFile(filename, []byte("changed"), 0600)
	})
	if len(f.changes) != 1 || !f.changes[0].Content {
		t.Fatal("missed offline change")
	}
	return f
}

func publishedChangeFixture(t *testing.T, change func(string) error) reviewFixture {
	t.Helper()
	_, after := publishedComparisons(t, change)
	return after
}

func publishedComparisons(t *testing.T, change func(string) error) (reviewFixture, reviewFixture) {
	t.Helper()
	f := reviewFixture{dir: reviewDirectory(t)}
	root := reviewDirectory(t)
	filename := filepath.Join(root.Name(), "private.conf")
	if err := os.WriteFile(filename, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	start := replaySegmentFixture(t).Context.Anchor.Cursor
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16}
	log, err := journal.CreateSegment(f.dir, reviewSegmentName, start, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	approved, cursor := approvedFixture(t, root, log, start)
	scan := func() integrity.Observation {
		t.Helper()
		monitor, err := integrity.NewMonitor(root, approved, log, cursor)
		if err != nil {
			t.Fatal(err)
		}
		obs, err := monitor.Poll(t.Context(), approved.Expected, nil)
		if e := monitor.Close(); e != nil {
			t.Fatal(e)
		}
		if err != nil || !obs.Scanned || !obs.Complete || !obs.Stale {
			t.Fatal("expected a complete first scan with a startup gap", err)
		}
		if obs.Head != approved.Expected || obs.Manager != "unknown" || obs.TransactionSHA256 != "" {
			t.Fatal("scan changed the approval or inferred a package association")
		}
		cursor = obs.Cursor
		return obs
	}
	first := scan()
	if first.ScanOnly || len(first.Changes) != 0 {
		t.Fatal("initial comparison changed")
	}
	// Change the file while the monitor is closed. No notification is available.
	if err := change(filename); err != nil {
		t.Fatal(err)
	}
	last := scan()
	f.changes = last.Changes
	// A missing inode prevents watch installation and adds a scan-only signal.
	frames := 6
	missing := len(last.Changes) == 1 && last.Changes[0].Missing
	if last.ScanOnly != missing {
		t.Fatal("unexpected watch status after restart")
	}
	if missing {
		frames++
	}
	trust, entries := publishReviewSegment(t, log, start, cursor, limits, frames)
	f.plan.Trust = trust
	f.evidence = IntegrityEvidence{Approval: approved, Files: first.PrivateFiles()}
	before := f.selectReviewEvent(t, entries[1].Ref, entries[3].Ref)
	before.changes = first.Changes
	f.evidence = IntegrityEvidence{Approval: approved, Files: last.PrivateFiles()}
	return before, f.selectReviewEvent(t, entries[3].Ref, entries[frames-1].Ref)
}

func publishReviewSegment(t *testing.T, log *journal.Segment, start, cursor v5.JournalCursor, limits journal.Limits, frames int) (v5.JournalExportContext, []journalEntry) {
	t.Helper()
	frozen, err := log.Freeze(cursor)
	if err != nil {
		t.Fatal(err)
	}
	history, err := v5.ReadEventJournalSegment(frozen.Data, v5.JournalReadContext{Start: start, MaxBytes: limits.MaxBytes, MaxFrames: limits.MaxFrames}, cursor)
	if err != nil || len(history.Records) != frames {
		t.Fatal("unexpected comparison history", err)
	}
	var payloads [][]byte
	for _, rec := range history.Records {
		payloads = append(payloads, rec.Payload)
	}
	signed := replayWithPayloads(t, 1, payloads...)
	if !bytes.Equal(frozen.Data, signed.Data) {
		t.Fatal("signed different bytes")
	}
	pub, err := log.PublishCheckpoint(signed.Checkpoint, signed.Signature, signed.Context)
	if err != nil {
		t.Fatal(err)
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	if pub.Next != signed.Expected {
		t.Fatal("unexpected published anchor")
	}
	entries, err := readSegment(signed, start.Identity)
	if err != nil || len(entries) != frames {
		t.Fatal("invalid replay", err)
	}
	return v5.JournalExportContext{Source: signed.Context, ExpectedNext: pub.Next, MaxBytes: limits.MaxBytes, MaxFrames: limits.MaxFrames}, entries
}

func (f reviewFixture) selectReviewEvent(t *testing.T, from, comparison v5.IncidentRecordReference) reviewFixture {
	t.Helper()
	var in Input
	for _, file := range []string{"incident-association.json", "incident-contradicted.json", "incident-unresolved.json"} {
		claim, err := v5.DecodeIncidentRelation(bindingData(t, file))
		if err != nil {
			t.Fatal(err)
		}
		claim.From, claim.To = from, comparison
		addReplayClaim(t, &in, claim)
	}
	// Only this synthetic fixture derives trusted inputs from its own records.
	f.plan = IntegrityPlan{Trust: f.plan.Trust, Event: comparison, BaselineSHA256: f.evidence.Approval.Expected.RecordSHA256,
		RequiredNativeSources: []string{"syswarden.integrity", "other.fixture"}, Expected: in.Expected}
	pin, err := f.plan.SelectionSHA256()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	f.access = IntegrityAccess{Authorized: true, SelectionSHA256: pin, Now: now, ValidUntil: now.Add(time.Minute)}
	f.evidence.Claims = in.Claims[:2:2]
	return f
}

func (f reviewFixture) review() ([]byte, error) {
	return ReviewPublishedIntegrity(f.dir, reviewSegmentName, f.access, f.plan, f.evidence)
}

func TestPublishedIntegrityReviewAfterRestart(t *testing.T) {
	f := publishedReviewFixture(t)
	raw, err := f.review()
	if err != nil {
		t.Fatal(err)
	}
	verify := func(data []byte) error {
		return VerifyIntegrityReview(data, f.dir, reviewSegmentName, f.access, f.plan, f.evidence)
	}
	if err := verify(raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, bytes.Repeat([]byte("x"), v5.MaxIntegrityReviewBytes+1), append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte("drift"), []byte("match"), 1), bytes.Replace(raw, []byte("stale=2"), []byte("stale=0"), 1)} {
		if verify(bad) == nil {
			t.Fatal("altered export verified")
		}
	}
	golden, err := os.ReadFile("testdata/integrity-review.json")
	if err != nil {
		t.Fatal(err)
	}
	// The checkpoint, inode, approval challenge and public keys vary each run.
	expected := bytes.Replace(golden, []byte(strings.Repeat("a", 64)), []byte(f.access.SelectionSHA256), 1)
	if !bytes.Equal(raw, expected) {
		t.Fatalf("unexpected private review %s", raw)
	}
	for _, value := range []string{"private.conf", "operator.private", "key.private", "original", f.plan.Event.RecordID,
		f.plan.Event.SHA256, f.plan.BaselineSHA256, f.plan.Expected[0].IncidentID, f.evidence.Files[0].SHA256} {
		if bytes.Contains(raw, []byte(value)) {
			t.Fatal("private evidence in frame")
		}
	}
	if data, err := json.Marshal(f.evidence); err != nil || string(data) != "{}" {
		t.Fatal("private evidence became serializable")
	}
	slices.Reverse(f.plan.Expected)
	slices.Reverse(f.plan.RequiredNativeSources)
	slices.Reverse(f.evidence.Claims)
	f.evidence.Claims = append(f.evidence.Claims, f.evidence.Claims[0])
	again, err := f.review()
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("order or retry changed review", err)
	}
	clear(raw)
	if !bytes.Equal(again, expected) || verify(again) != nil {
		t.Fatal("caller changed later read")
	}
	// Missing claims are visible only while an exact link to the comparison remains.
	f.evidence.Claims = f.evidence.Claims[:1]
	if verify(again) == nil {
		t.Fatal("missing claim did not invalidate the export")
	}
	again, err = f.review()
	if err != nil || !bytes.Contains(again, []byte("missing claims 2")) || !bytes.Contains(again, []byte("contradicting=1")) {
		t.Fatal("missing or contrary claim concealed", err)
	}
}

func TestPublishedIntegrityReviewRefusesUnboundInputs(t *testing.T) {
	source := publishedReviewFixture(t)
	for name, change := range map[string]func(*reviewFixture){
		"revoked":              func(f *reviewFixture) { f.access.Authorized = false },
		"expired":              func(f *reviewFixture) { f.access.Now = f.access.ValidUntil },
		"future":               func(f *reviewFixture) { f.access.ValidUntil = f.access.Now.Add(25 * time.Hour) },
		"no pin":               func(f *reviewFixture) { f.access.SelectionSHA256 = "" },
		"other comparison":     func(f *reviewFixture) { f.plan.Event.SHA256 = strings.Repeat("b", 64) },
		"other membership":     func(f *reviewFixture) { f.plan.Trust.Source.Anchor.Cursor.Identity.Epoch = "different" },
		"scope":                func(f *reviewFixture) { f.plan.BaselineSHA256 = strings.Repeat("c", 64) },
		"missing source pin":   func(f *reviewFixture) { f.plan.RequiredNativeSources = f.plan.RequiredNativeSources[:1] },
		"missing relation pin": func(f *reviewFixture) { f.plan.Expected = f.plan.Expected[:2] },
		"unlisted observation": func(f *reviewFixture) { f.evidence.Files = nil },
		"other metadata": func(f *reviewFixture) {
			f.evidence.Files = slices.Clone(f.evidence.Files)
			f.evidence.Files[0].UID = "1234567"
		},
		"unrelated signer": func(f *reviewFixture) {
			f.evidence.Approval.Authority.PublicKey = f.plan.Trust.Source.Authority.PublicKey
		},
		"reused signer": func(f *reviewFixture) {
			f.evidence.Package = &integrity.PackageEvidence{Authority: integrity.PackageAuthority{PublicKey: f.plan.Trust.Source.Authority.PublicKey}}
		},
		"no link":           func(f *reviewFixture) { f.evidence.Claims = nil },
		"wrong end":         func(f *reviewFixture) { f.plan.Trust.ExpectedNext.Cursor.NextSequence++ },
		"excess claims":     func(f *reviewFixture) { f.evidence.Claims = make([][]byte, MaxRelations+1) },
		"partial window":    func(f *reviewFixture) { f.plan.Trust.MaxFrames = 5 },
		"wrong attribution": func(f *reviewFixture) { f.evidence.Claims = [][]byte{bindingData(t, "incident-contradicted.json")} },
	} {
		t.Run(name, func(t *testing.T) {
			f := source
			change(&f)
			if raw, err := f.review(); err == nil || raw != nil {
				t.Fatal("unexpected frame")
			}
		})
	}
	if _, err := source.review(); err != nil {
		t.Fatal("failed reads modified stored evidence", err)
	}
}

func TestIntegritySignalsAndUnboundReview(t *testing.T) {
	r := v5.IntegrityReview{}
	for _, code := range []string{"fim_overflow", "fim_stale", "fim_invalidated", "fim_scan_only", "fim_incomplete", "fim_match", "fim_drift"} {
		countSignal(&r, code)
	}
	if r.Stale != 1 || r.Overflow != 1 || r.Invalidated != 1 || r.ScanOnly != 1 || r.Incomplete != 1 {
		t.Fatal("reported gap erased")
	}
	in := replayFixture(t)
	events, err := readSegment(in.Segment, in.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := in.integrityFrame(events[1].Ref, strings.Repeat("a", 64), IntegrityEvidence{}); err != ErrUnboundClaim || raw != nil {
		t.Fatal("unrelated event became an incident link", err)
	}
}

func TestReviewReportsLimitedContradictions(t *testing.T) {
	in := replayFixture(t)
	view := replayCheck(t, in)
	links := view.Incidents[0].Links
	for i := range links {
		switch links[i].Relation.Support.Value {
		case "supporting":
			links[i].Relation.Support.State = v5.Stale
		case "contradicting":
			links[i].Relation.Support.State = v5.Partial
		}
	}
	var r v5.IntegrityReview
	if !summarizeLinks(&r, links, links[0].Relation.From) || r.Supporting != 1 || r.Contradicting != 1 || r.StaleClaims != 1 || r.PartialClaims != 1 || r.Unknown != 1 || r.Hypotheses != 1 {
		t.Fatal("partial contradiction or uncertainty lost")
	}
}

func TestReviewPlanRequiresOneScopedIncident(t *testing.T) {
	f := publishedReviewFixture(t)
	for name, change := range map[string]func(*IntegrityPlan){
		"no incident": func(p *IntegrityPlan) { p.Expected = nil },
		"ambiguous":   func(p *IntegrityPlan) { p.Expected[1].IncidentID = "other" },
		"duplicate":   func(p *IntegrityPlan) { p.Expected[1] = p.Expected[0] },
		"oversize":    func(p *IntegrityPlan) { p.Expected = make([]Pin, MaxRelations+1) },
		"no monitor":  func(p *IntegrityPlan) { p.RequiredNativeSources = []string{"other"} },
		"duplicate sources": func(p *IntegrityPlan) {
			p.RequiredNativeSources = []string{"syswarden.integrity", "syswarden.integrity"}
		},
		"unselected comparison": func(p *IntegrityPlan) { p.Event.Schema = v5.PolicyDecisionSchema },
		"no checkpoint":         func(p *IntegrityPlan) { p.Trust.ExpectedNext.PreviousSHA256 = "" },
		"no signer":             func(p *IntegrityPlan) { p.Trust.Source.Authority.PublicKey = nil },
	} {
		t.Run(name, func(t *testing.T) {
			plan := f.plan
			plan.Expected = slices.Clone(plan.Expected)
			change(&plan)
			if value, err := plan.SelectionSHA256(); err == nil || value != "" {
				t.Fatal("bad plan received a selection digest")
			}
		})
	}
	other := f.plan
	other.Trust.Source.Authority.PublicKey = bytes.Repeat([]byte{0x36}, ed25519.PublicKeySize)
	if pin, err := other.SelectionSHA256(); err != nil || pin == f.access.SelectionSHA256 {
		t.Fatal("selection did not bind the journal signer", err)
	}
}
