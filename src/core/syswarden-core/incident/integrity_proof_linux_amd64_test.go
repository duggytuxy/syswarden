package incident

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"syswarden-core/capsule"
	"syswarden-core/integrity"
	"syswarden-core/journal"
)

type proofExample struct {
	publication IntegrityPublication
	grant       IntegrityPermit
	trust       capsule.Trust
	signer      ed25519.PrivateKey
	wire        []byte
}

func (c proofExample) permit(op IntegrityOperation) IntegrityResolver {
	return func() (IntegrityPermit, error) {
		g := c.grant
		g.Operation = op
		return g, nil
	}
}

func newProofExample(t *testing.T, f reviewFixture) proofExample {
	t.Helper()
	p := IntegrityPublication{Directory: f.dir, Name: reviewSegmentName, Plan: f.plan, Evidence: f.evidence}
	at := f.access.Now.Unix()
	e, err := p.Prepare(f.access, 7, at-5)
	if err != nil {
		t.Fatal(err)
	}
	root, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snap := capsule.Snapshot{Identity: e.Identity, Scope: capsule.IntegrityScope(e.SelectionSHA256),
		Signer: pub, Generation: 1, NotBefore: at - 60, NotAfter: at + 90, AsOf: at - 10, FreshUntil: at + 75, Status: capsule.Active}
	msg, err := capsule.IntegritySnapshotSigningMessage(snap)
	if err != nil {
		t.Fatal(err)
	}
	trust := capsule.Trust{Root: root, Snapshot: snap, SnapshotSHA256: proofSHA256(msg), Signature: ed25519.Sign(rootKey, msg)}
	g := IntegrityPermit{Now: f.access.Now, Expected: e, RootSHA256: proofSHA256(root), SnapshotSHA256: trust.SnapshotSHA256}
	c := proofExample{publication: p, grant: g, trust: trust, signer: signer}
	c.wire, err = p.Sign(c.permit(SignRedacted), trust, signer)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (c proofExample) verify() (IntegrityResult, error) {
	return c.publication.Verify(c.wire, c.permit(VerifyPrivate), c.trust)
}

func denyIntegrityResult(t *testing.T, got IntegrityResult, err error) {
	t.Helper()
	if !errors.Is(err, ErrIntegrityRead) || got.Report != (capsule.IntegrityReport{}) || got.Frame != nil || got.Digest != ([sha256.Size]byte{}) {
		t.Fatal("failed verification exposed a partial result")
	}
}

func TestIntegrityProofAfterRestart(t *testing.T) {
	for _, missing := range []bool{false, true} {
		name := "integrity-review"
		change := func(filename string) error { return os.WriteFile(filename, []byte("changed"), 0600) }
		if missing {
			name = "integrity-missing"
			change = os.Remove
		}
		t.Run(name, func(t *testing.T) {
			f := publishedChangeFixture(t, change)
			c := newProofExample(t, f)
			e := c.grant.Expected
			receipt, err := journal.ExportPublishedSegment(f.dir, reviewSegmentName, f.plan.Trust)
			if err != nil || proofSHA256(receipt) != e.JournalSHA256 || e.BaselineSHA256 != f.evidence.Approval.Expected.RecordSHA256 || e.EventSHA256 != f.plan.Event.SHA256 {
				t.Fatal("commitment differs from independent journal or approval")
			}
			raw, err := f.review()
			if err != nil || proofSHA256(raw) != e.FrameSHA256 {
				t.Fatal("changed private review")
			}
			// Only the normalized selection pin is synthetic in the adapter fixture.
			golden, err := os.ReadFile("testdata/" + name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			placeholder := "a"
			if missing {
				placeholder = "b"
			}
			if !bytes.Equal(bytes.Replace(golden, []byte(strings.Repeat(placeholder, 64)), []byte(f.access.SelectionSHA256), 1), raw) {
				t.Fatal("private review disagrees with the CLI and terminal example")
			}
			for _, secret := range [][]byte{raw, receipt, c.signer, c.signer.Seed(), c.trust.Root, c.trust.Snapshot.Signer,
				f.evidence.Approval.Document, f.evidence.Approval.Signature, []byte("private.conf"), []byte(f.dir.Name()),
				f.evidence.Claims[0], []byte(e.SelectionSHA256), []byte(e.BaselineSHA256), []byte(e.FrameSHA256)} {
				if len(secret) == 0 || bytes.Contains(c.wire, secret) {
					t.Fatal("private material in capsule")
				}
			}
			// The offline recipient has commitments and public trust only.
			c.grant.Now = c.grant.Now.Add(2 * time.Second)
			report, err := capsule.VerifyIntegrity(c.wire, e, c.trust, c.grant.Now.Unix())
			if err != nil || !report.Authentic || !report.Redacted || report.SignedAt != f.access.Now.Unix() {
				t.Fatal("offline proof failed", err)
			}
			local, err := c.verify()
			if err != nil || report != local.Report || !bytes.Equal(local.Frame, raw) || local.Digest != sha256.Sum256(raw) {
				t.Fatal("private replay disagrees", err)
			}
			safe, err := json.Marshal(local)
			if err != nil || bytes.Contains(safe, []byte("Frame")) || bytes.Contains(safe, []byte("Digest")) {
				t.Fatal("private frame entered JSON")
			}
			if b, err := json.Marshal(c.publication); err != nil || string(b) != "{}" {
				t.Fatal("private archive entered JSON")
			}
			clear(local.Frame)
			again, err := c.verify()
			if err != nil || !bytes.Equal(again.Frame, raw) {
				t.Fatal("mutated result changed the original publication")
			}
		})
	}
}

func TestIntegrityProofBindsInputs(t *testing.T) {
	f := publishedReviewFixture(t)
	c := newProofExample(t, f)
	reversed := c
	reversed.publication.Evidence.Claims = slices.Clone(f.evidence.Claims)
	slices.Reverse(reversed.publication.Evidence.Claims)
	if _, err := reversed.verify(); err != nil {
		t.Fatal("order changed the approved multiset", err)
	}
	// Replay collapses duplicate claims for display. A capsule must retain the
	// distinction between the two supplied sets even with an identical frame.
	extra := c.publication
	extra.Evidence.Claims = append(slices.Clone(f.evidence.Claims), f.evidence.Claims[0])
	expected := c.grant.Expected
	changed, err := extra.Prepare(f.access, expected.Revision, expected.ValidFrom)
	if err != nil || expected.FrameSHA256 != changed.FrameSHA256 || expected.InputsSHA256 == changed.InputsSHA256 {
		t.Fatal("identical counts concealed changed inputs", err)
	}
	if wire, err := extra.Sign(c.permit(SignRedacted), c.trust, c.signer); err == nil || wire != nil {
		t.Fatal("signed an unapproved set")
	}
	c.publication = extra
	got, err := c.verify()
	denyIntegrityResult(t, got, err)
	c.grant.Expected = changed
	got, err = c.verify()
	denyIntegrityResult(t, got, err)
}

func TestIntegrityProofFailsClosed(t *testing.T) {
	source := newProofExample(t, publishedReviewFixture(t))
	for name, change := range map[string]func(*proofExample){
		"zero revision":      func(c *proofExample) { c.grant.Expected.Revision = 0 },
		"wrong frame":        func(c *proofExample) { c.grant.Expected.FrameSHA256 = proofSHA256(nil) },
		"wrong receipt":      func(c *proofExample) { c.grant.Expected.JournalSHA256 = proofSHA256(nil) },
		"changed event":      func(c *proofExample) { c.publication.Plan.Event.SHA256 = proofSHA256(nil) },
		"missing authority":  func(c *proofExample) { c.grant.RootSHA256 = "" },
		"wrong snapshot":     func(c *proofExample) { c.grant.SnapshotSHA256 = proofSHA256(nil) },
		"untrusted key":      func(c *proofExample) { c.trust.Signature = nil },
		"withdrawn claim":    func(c *proofExample) { c.publication.Evidence.Claims = c.publication.Evidence.Claims[:1] },
		"wrong history":      func(c *proofExample) { c.publication.Plan.Trust.ExpectedNext.Cursor.NextSequence++ },
		"absent journal":     func(c *proofExample) { c.publication.Directory = nil },
		"wrong baseline":     func(c *proofExample) { c.publication.Evidence.Approval.Expected.Generation++ },
		"missing comparison": func(c *proofExample) { c.publication.Evidence.Files = nil },
		"invalid witness":    func(c *proofExample) { c.publication.Evidence.Package = &integrity.PackageEvidence{} },
		"start":              func(c *proofExample) { c.grant.Now = time.Unix(c.grant.Expected.ValidFrom-1, 0) },
		"end":                func(c *proofExample) { c.grant.Now = time.Unix(c.grant.Expected.ValidUntil, 0) },
	} {
		t.Run(name, func(t *testing.T) {
			c := source
			change(&c)
			if b, err := c.publication.Sign(c.permit(SignRedacted), c.trust, c.signer); err == nil || b != nil {
				t.Fatal("signed after loss of authority or evidence")
			}
			got, err := c.verify()
			denyIntegrityResult(t, got, err)
		})
	}
	for _, raw := range [][]byte{nil, source.wire[1:], make([]byte, capsule.MaxBytes+1)} {
		got, err := source.publication.Verify(raw, source.permit(VerifyPrivate), source.trust)
		denyIntegrityResult(t, got, err)
	}
	if _, err := source.verify(); err != nil {
		t.Fatal("failed read changed the original proof", err)
	}
}

func TestIntegrityProofSeparateKeys(t *testing.T) {
	f := publishedReviewFixture(t)
	c := newProofExample(t, f)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c.publication.Evidence.Package = &integrity.PackageEvidence{Authority: integrity.PackageAuthority{PublicKey: other}}
	if !c.publication.separateKeys(c.trust) {
		t.Fatal("independent keys refused")
	}
	if e, err := c.publication.Prepare(f.access, 1, f.access.Now.Unix()); err == nil || e != (capsule.IntegrityCommitment{}) {
		t.Fatal("unverified witness accepted for signing")
	}
	for _, key := range []ed25519.PublicKey{f.plan.Trust.Source.Authority.PublicKey, f.evidence.Approval.Authority.PublicKey, other} {
		trust := c.trust
		trust.Root = key
		if c.publication.separateKeys(trust) {
			t.Fatal("reused evidence root")
		}
		trust = c.trust
		trust.Snapshot.Signer = key
		if c.publication.separateKeys(trust) {
			t.Fatal("reused evidence signer")
		}
	}
}

func TestIntegrityProofAuthorization(t *testing.T) {
	c := newProofExample(t, publishedReviewFixture(t))
	p := c.publication
	if raw, err := p.Sign(c.permit(VerifyPrivate), c.trust, c.signer); err == nil || raw != nil {
		t.Fatal("read permission authorized signing")
	}
	for _, resolve := range []IntegrityResolver{nil, c.permit(SignRedacted)} {
		got, err := p.Verify(c.wire, resolve, c.trust)
		denyIntegrityResult(t, got, err)
	}
	for _, stage := range []int{2, 3} {
		for _, op := range []IntegrityOperation{SignRedacted, VerifyPrivate} {
			for _, change := range []string{"revoked", "revision", "signature policy", "clock", "expiry"} {
				calls := 0
				current := func() (IntegrityPermit, error) {
					calls++
					g := c.grant
					g.Operation = op
					if calls == stage {
						switch change {
						case "revoked":
							return IntegrityPermit{}, ErrIntegrityRead
						case "revision":
							g.Expected.Revision++
						case "signature policy":
							g.SnapshotSHA256 = proofSHA256(nil)
						case "clock":
							g.Now = g.Now.Add(-time.Nanosecond)
						case "expiry":
							g.Now = time.Unix(g.Expected.ValidUntil, 0)
						}
					}
					return g, nil
				}
				if op == SignRedacted {
					if raw, err := p.Sign(current, c.trust, c.signer); err == nil || raw != nil {
						t.Fatal("signed on a stale grant", change)
					}
				} else {
					got, err := p.Verify(c.wire, current, c.trust)
					denyIntegrityResult(t, got, err)
				}
				if calls != stage {
					t.Fatal("wrong authority check boundary", change, stage, calls)
				}
			}
		}
	}
}

func TestIntegrityProofReauthorization(t *testing.T) {
	c := newProofExample(t, publishedReviewFixture(t))
	old := c.wire
	// A grant issued before a new operation can authorize a replacement
	// proof. It must not extend or reassign a previously issued proof.
	c.grant.Expected.Revision++
	got, err := c.verify()
	denyIntegrityResult(t, got, err)
	c.wire, err = c.publication.Sign(c.permit(SignRedacted), c.trust, c.signer)
	if err != nil || bytes.Equal(old, c.wire) {
		t.Fatal("missing replacement proof", err)
	}
	if got, err = c.verify(); err != nil || !got.Report.Authentic {
		t.Fatal("replacement proof failed", err)
	}
	c.grant.Expected.Revision--
	got, err = c.verify()
	denyIntegrityResult(t, got, err)
}

func TestIntegrityProofRejectBeforeReplay(t *testing.T) {
	c := newProofExample(t, publishedReviewFixture(t))
	calls := 0
	check := func() (IntegrityPermit, error) {
		calls++
		return c.permit(VerifyPrivate)()
	}
	corrupt := bytes.Clone(c.wire)
	corrupt[len(corrupt)-1] ^= 1
	got, err := c.publication.Verify(corrupt, check, c.trust)
	denyIntegrityResult(t, got, err)
	if calls != 1 {
		t.Fatal("untrusted proof reached private replay")
	}
	calls = 0
	// A damaged but present publication passes metadata checks. Only the
	// authenticated proof and second permit may reach the locked replay.
	if err := fixtureRoot(t, c.publication.Directory).WriteFile(reviewSegmentName, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = c.publication.Verify(c.wire, check, c.trust)
	denyIntegrityResult(t, got, err)
	if calls != 2 {
		t.Fatal("verified proof bypassed the original journal")
	}
	calls = 0
	c.publication.Directory = nil
	got, err = c.publication.Verify(c.wire, check, c.trust)
	denyIntegrityResult(t, got, err)
	if calls != 0 {
		t.Fatal("requested authority without a journal handle")
	}
}
