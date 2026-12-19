package incident

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
)

func (c proofExample) pageGrant() IntegrityPageGrant {
	permit := c.grant
	permit.Operation = DisplayPrivate
	return IntegrityPageGrant{Permit: permit, ScopeSHA256: proofSHA256([]byte("viewer")),
		ProofSHA256: proofSHA256(c.wire), ValidUntil: permit.Now.Unix() + 180}
}

func (g IntegrityPageGrant) resolve() (IntegrityPageGrant, error) {
	return g, nil
}

func denyIntegrityPage(t *testing.T, c proofExample, resolve IntegrityPageResolver) {
	t.Helper()
	got, err := c.publication.Page(c.wire, resolve, c.trust)
	if err != ErrIntegrityRead || got.Frame != nil || got.Digest != ([sha256.Size]byte{}) {
		t.Fatal("failed display exposed a partial result or private error")
	}
}

func TestIntegrityPageAfterRestart(t *testing.T) {
	for name, change := range map[string]func(string) error{
		"modified": func(filename string) error { return os.WriteFile(filename, []byte("changed"), 0600) },
		"missing":  os.Remove,
	} {
		t.Run(name, func(t *testing.T) {
			f := publishedChangeFixture(t, change)
			c := newProofExample(t, f)
			grant := c.pageGrant()
			original, err := c.verify()
			if err != nil {
				t.Fatal(err)
			}
			dir, err := os.Open(f.dir.Name())
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			c.publication.Directory = dir
			got, err := c.publication.Page(c.wire, grant.resolve, c.trust)
			if err != nil || sha256.Sum256(got.Frame) != got.Digest {
				t.Fatal("missing or unbound display", err)
			}
			page, err := v5.DecodeIntegrityPage(got.Frame)
			expected := grant.Permit.Expected
			if err != nil || page.Scope != grant.ScopeSHA256 || page.Selection != expected.SelectionSHA256 ||
				page.Revision != expected.Revision || page.At != grant.Permit.Now.Unix() || page.Until != expected.ValidUntil {
				t.Fatal("page did not bind the exact display grant", err)
			}
			frame, err := v5.EncodeIntegrityReview(page.Review)
			if err != nil || !bytes.Equal(frame, original.Frame) || proofSHA256(frame) != expected.FrameSHA256 {
				t.Fatal("display differs from the verified v1 review")
			}
			for _, secret := range [][]byte{c.wire, c.trust.Root, c.trust.Snapshot.Signer, f.evidence.Approval.Document,
				f.evidence.Claims[0], []byte("private.conf"), []byte("operator.private"), []byte(dir.Name()),
				[]byte(grant.ProofSHA256), []byte(expected.BaselineSHA256), []byte(expected.JournalSHA256),
				[]byte(expected.EventSHA256), []byte(expected.InputsSHA256), []byte(expected.FrameSHA256)} {
				if bytes.Contains(got.Frame, secret) {
					t.Fatal("private evidence in display")
				}
			}
			for _, private := range []any{got, grant} {
				if b, err := json.Marshal(private); err != nil || string(b) != "{}" {
					t.Fatal("serialized private page or grant")
				}
			}
			clear(got.Frame)
			again, err := c.publication.Page(c.wire, grant.resolve, c.trust)
			if err != nil || sha256.Sum256(again.Frame) != got.Digest {
				t.Fatal("the previous result was reused")
			}
			denyIntegrityPage(t, c, func() (IntegrityPageGrant, error) {
				return grant, errors.New("private revocation reason")
			})
			if err := os.Remove(filepath.Join(dir.Name(), reviewSegmentName)); err != nil {
				t.Fatal(err)
			}
			denyIntegrityPage(t, c, grant.resolve)
		})
	}
}

func TestIntegrityPageRequiresExactProofAndHistory(t *testing.T) {
	original := newProofExample(t, publishedReviewFixture(t))
	g := original.pageGrant()
	denyIntegrityPage(t, original, nil)
	if raw, err := original.publication.Sign(original.permit(DisplayPrivate), original.trust, original.signer); err == nil || raw != nil {
		t.Fatal("display grant authorized signing")
	}
	result, err := original.publication.Verify(original.wire, original.permit(DisplayPrivate), original.trust)
	denyIntegrityResult(t, result, err)
	for name, edit := range map[string]func(*proofExample){
		"history":  func(c *proofExample) { c.publication.Plan.Trust.ExpectedNext.Cursor.NextSequence++ },
		"approval": func(c *proofExample) { c.publication.Evidence.Approval.Expected.Generation++ },
		"files":    func(c *proofExample) { c.publication.Evidence.Files = nil },
		"claims":   func(c *proofExample) { c.publication.Evidence.Claims = c.publication.Evidence.Claims[:1] },
		"duplicate claim with unchanged counts": func(c *proofExample) {
			e := &c.publication.Evidence
			e.Claims = append(slices.Clone(e.Claims), e.Claims[0])
		},
		"event":         func(c *proofExample) { c.publication.Plan.Event.SHA256 = proofSHA256(nil) },
		"signer":        func(c *proofExample) { c.trust.Snapshot.Signer = c.trust.Root },
		"corrupt proof": func(c *proofExample) { c.wire = bytes.Clone(c.wire); c.wire[0] ^= 1 },
		"oversize":      func(c *proofExample) { c.wire = make([]byte, capsule.MaxBytes+1) },
	} {
		t.Run(name, func(t *testing.T) {
			c := original
			edit(&c)
			// Even a matching proof pin cannot replace signature verification.
			denyIntegrityPage(t, c, c.pageGrant().resolve)
		})
	}
	// A second valid signature over the same commitment at a later time
	// still cannot substitute for the one approved for this display.
	c := original
	c.grant.Now = c.grant.Now.Add(time.Second)
	c.wire, err = c.publication.Sign(c.permit(SignRedacted), c.trust, c.signer)
	if err != nil || bytes.Equal(c.wire, original.wire) {
		t.Fatal("failed to sign a distinct proof", err)
	}
	g.Permit.Now = c.grant.Now
	denyIntegrityPage(t, c, g.resolve)
}

func TestIntegrityPageRefresh(t *testing.T) {
	c := newProofExample(t, publishedReviewFixture(t))
	grant := c.pageGrant()
	for _, scope := range []string{"", strings.Repeat("0", 64), strings.Repeat("A", 64)} {
		bad := grant
		bad.ScopeSHA256 = scope
		denyIntegrityPage(t, c, bad.resolve)
	}
	for _, op := range []IntegrityOperation{SignRedacted, VerifyPrivate} {
		bad := grant
		bad.Permit.Operation = op
		denyIntegrityPage(t, c, bad.resolve)
	}
	for _, stage := range []int{2, 3, 4} {
		for name, edit := range map[string]func(*IntegrityPageGrant){
			"revision":   func(g *IntegrityPageGrant) { g.Permit.Expected.Revision++ },
			"proof":      func(g *IntegrityPageGrant) { g.ProofSHA256 = proofSHA256(nil) },
			"scope":      func(g *IntegrityPageGrant) { g.ScopeSHA256 = proofSHA256(nil) },
			"extension":  func(g *IntegrityPageGrant) { g.ValidUntil++ },
			"operation":  func(g *IntegrityPageGrant) { g.Permit.Operation = VerifyPrivate },
			"clock":      func(g *IntegrityPageGrant) { g.Permit.Now = g.Permit.Now.Add(-time.Nanosecond) },
			"expiry":     func(g *IntegrityPageGrant) { g.Permit.Now = time.Unix(g.ValidUntil, 0) },
			"revocation": nil,
		} {
			calls := 0
			denyIntegrityPage(t, c, func() (IntegrityPageGrant, error) {
				calls++
				g := grant
				g.ValidUntil = g.Permit.Now.Unix() + 15
				if calls == stage {
					if edit == nil {
						return g, ErrIntegrityRead
					}
					edit(&g)
				}
				return g, nil
			})
			if calls != stage {
				t.Fatal("missed display authorization boundary", name, stage)
			}
		}
	}
}

func TestIntegrityPageBorrowedInputs(t *testing.T) {
	c := newProofExample(t, publishedReviewFixture(t))
	g := c.pageGrant()
	for _, data := range [][]byte{c.wire, c.trust.Signature, c.trust.Snapshot.Signer, c.publication.Evidence.Claims[0],
		c.publication.Plan.Trust.Source.Authority.PublicKey, c.publication.Evidence.Approval.Document} {
		calls := 0
		denyIntegrityPage(t, c, func() (IntegrityPageGrant, error) {
			calls++
			if calls == 4 {
				data[0] ^= 1
			}
			return g, nil
		})
		if calls != 4 {
			t.Fatal("did not reach the final refresh")
		}
		data[0] ^= 1
	}
}

func TestIntegrityPageDeadlines(t *testing.T) {
	f := publishedReviewFixture(t)
	f.access.ValidUntil = f.access.Now.Add(3 * time.Minute)
	c := newProofExample(t, f)
	start := c.grant.Now.Unix()
	root, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                          string
		expiry, fresh, audience, want int64
	}{
		{"audience", 150, 140, 13, 13},
		{"snapshot", 44, 140, 140, 44},
		{"freshness", 150, 35, 140, 35},
		{"page", 150, 140, 140, 92},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := c
			s := &c.trust.Snapshot
			s.NotAfter, s.FreshUntil = start+tc.expiry, start+tc.fresh
			msg, err := capsule.IntegritySnapshotSigningMessage(*s)
			if err != nil {
				t.Fatal(err)
			}
			c.trust.Root, c.trust.Signature = root, ed25519.Sign(key, msg)
			c.trust.SnapshotSHA256 = proofSHA256(msg)
			c.grant.RootSHA256, c.grant.SnapshotSHA256 = proofSHA256(root), c.trust.SnapshotSHA256
			c.wire, err = c.publication.Sign(c.permit(SignRedacted), c.trust, c.signer)
			if err != nil {
				t.Fatal(err)
			}
			g := c.pageGrant()
			g.ValidUntil = start + tc.audience
			calls := 0
			last := time.Unix(start+tc.want, 0).UTC()
			final := last.Add(-time.Nanosecond)
			current := func() (IntegrityPageGrant, error) {
				next := g
				next.Permit.Now = g.Permit.Now.Add(time.Duration(calls) * time.Second)
				calls++
				if calls == 4 {
					next.Permit.Now = final
				}
				return next, nil
			}
			got, err := c.publication.Page(c.wire, current, c.trust)
			if err != nil || calls != 4 {
				t.Fatal("display failed before its exclusive deadline", err)
			}
			page, err := v5.DecodeIntegrityPage(got.Frame)
			if err != nil || page.At != start+2 || page.Until != last.Unix() {
				t.Fatal("page exceeded its authority or renewed an expired window", err)
			}
			calls, final = 0, last
			denyIntegrityPage(t, c, current)
		})
	}
}
