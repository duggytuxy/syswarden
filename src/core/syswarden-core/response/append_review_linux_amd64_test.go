package response

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"

	"syswarden-core/capsule"
)

type recoveredAppendCase struct {
	view   IncidentReview
	access RecoveredAppendAccess
	next   Receipt
	raw    []byte
	key    ed25519.PrivateKey
}

func (c recoveredAppendCase) sign(t *testing.T, r Receipt, at int64, redact bool) []byte {
	t.Helper()
	e, err := r.Evidence(redact)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := capsule.Sign(e, c.view.Trust, at, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func recoveredAppendFixture(t *testing.T, kind string, event Event, prior ...Event) recoveredAppendCase {
	t.Helper()
	v, a := incidentReviewFixture(t, kind, prior...)
	prefix := v.Selection.History
	proposal := observe(prefix, event)
	next, _, err := advance(prefix, proposal)
	if err != nil {
		t.Fatal(err)
	}
	// Compute both expected projections without reading the disputed file.
	e, err := next.Evidence(true)
	if err != nil {
		t.Fatal(err)
	}
	now := next.at + 10
	trust, key := reviewSigningTrust(t, e, now)
	v.Trust = trust
	v.Reader, v.Selection.Peer = reviewReader(t, e.Identity, func() time.Time { return time.Unix(now, 0) })
	c := recoveredAppendCase{view: v, next: next, key: key}
	c.view.Capsule = c.sign(t, prefix, prefix.at+1, true)
	c.raw = c.sign(t, next, next.at, true)
	a.CapsuleSHA256 = fingerprint(c.view.Capsule)
	a.ValidFrom, a.ValidUntil = next.at, now+100
	c.access = RecoveredAppendAccess{RecoveryAccess: RecoveryAccess{IncidentAccess: a, Proposed: proposal},
		NextHeadSHA256: next.Head(), NextCapsuleSHA256: fingerprint(c.raw)}
	return c
}

func (c recoveredAppendCase) received(t *testing.T) (IncidentReview, *os.File, *os.File) {
	t.Helper()
	v := c.view
	v.Capsule = nil
	return v, receivedFixture(t, c.view.Capsule), receivedFixture(t, c.raw)
}

func (c recoveredAppendCase) refuse(t *testing.T) {
	t.Helper()
	current := func() (RecoveredAppendAccess, error) { return c.access, nil }
	if raw, err := c.view.ReviewRecoveredAppend(c.raw, current); err != ErrProjection || raw != nil {
		t.Fatal("released an unproven successor", err)
	}
	v, prefix, next := c.received(t)
	if raw, err := v.ReviewReceivedAppend(prefix, next, current); err != ErrProjection || raw != nil {
		t.Fatal("released an unproven received successor", err)
	}
}

func TestRecoveredAppendMatchesIndependentReview(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		prior  []Event
		event  Event
		status string
	}{
		{Block, []Event{Applied, Verified}, Expired, "expired / Observation redacted / Rollback not_applicable"},
		{Block, []Event{Applied}, RollbackStarted, "partial / Observation redacted / Rollback missing"},
		{Isolate, []Event{Partial, RollbackStarted}, Failed, "failed / Observation redacted / Rollback missing"},
		{Isolate, []Event{Applied, RollbackStarted}, RolledBack, "rolled_back / Observation redacted / Rollback redacted"},
		{Quarantine, []Event{Applied}, Verified, "verified / Observation redacted / Rollback not_applicable"},
	} {
		t.Run(tc.kind+"/"+string(tc.event), func(t *testing.T) {
			c := recoveredAppendFixture(t, tc.kind, tc.event, tc.prior...)
			c.refuse(t) // Two signatures alone cannot establish that the append exists.
			v, g := c.view, c.access
			if data, err := json.Marshal(g); err != nil || string(data) != "{}" {
				t.Fatal("private recovery grant leaked")
			}
			prefix := v.Selection.History
			interruptWriter(t, v.Directory, prefix, tc.event)
			v.Directory = privateDir(t, v.Directory.Name())
			ordinary, a := v, g.IncidentAccess
			ordinary.Capsule, a.CapsuleSHA256, a.HeadSHA256 = c.raw, g.NextCapsuleSHA256, g.NextHeadSHA256
			receipt, err := RecoverReviewed(v.Directory, v.Request, g.ApprovalSHA256, g.NextHeadSHA256, c.next.at+10)
			if err != nil {
				t.Fatal(err)
			}
			ordinary.Selection.History = receipt
			want, err := ordinary.Read(func() (IncidentAccess, error) { return a, nil })
			var f IncidentFrame
			if err != nil || json.Unmarshal(want, &f) != nil || len(f.Lines) != 9 || f.Lines[7] != "History "+tc.status ||
				f.Lines[5] != "Sources missing 1 / Contradictions 0 / Degraded true" {
				t.Fatal("unexpected successor history or missing source", err)
			}
			received, priorFile, nextFile := c.received(t)
			received.Directory = v.Directory
			for _, file := range []*os.File{priorFile, nextFile} {
				if _, err := file.Seek(7, io.SeekStart); err != nil {
					t.Fatal(err)
				}
			}
			for _, retained := range []Receipt{prefix, {}} {
				v.Selection.History = retained
				calls := 0
				current := func() (RecoveredAppendAccess, error) { calls++; return g, nil }
				got, err := v.ReviewRecoveredAppend(c.raw, current)
				if err != nil || calls != 2 || !bytes.Equal(got, want) {
					t.Fatal("recovered display disagrees with independent review", err)
				}
				received.Selection.History = retained
				calls = 0
				frame, err := received.ReviewReceivedAppend(priorFile, nextFile, current)
				if err != nil || calls != 2 || !bytes.Equal(frame, want) {
					t.Fatal("received display disagrees with independent review", err)
				}
				for _, secret := range [][]byte{c.key.Seed(), []byte(g.Proposed.EvidenceSHA256), []byte(g.NextHeadSHA256), []byte(g.NextCapsuleSHA256)} {
					if bytes.Contains(got, secret) {
						t.Fatal("private recovery evidence disclosed")
					}
				}
			}
			for file, original := range map[*os.File][]byte{priorFile: c.view.Capsule, nextFile: c.raw} {
				if at, err := file.Seek(0, io.SeekCurrent); err != nil || at != 7 {
					t.Fatal("review moved or closed a received file", err)
				}
				if data, err := os.ReadFile(file.Name()); err != nil || !bytes.Equal(data, original) {
					t.Fatal("review changed a received capsule", err)
				}
			}
		})
	}
}

func TestRecoveredAppendRequiresExactSuffix(t *testing.T) {
	c := recoveredAppendFixture(t, Block, Applied)
	v := c.view
	root, err := os.OpenRoot(v.Directory.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	name := slot(c.next.plan)
	read := func() []byte {
		t.Helper()
		data, err := root.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := read()
	_, complete := appendReview(t, v.Selection.History, before, Applied)
	_, extra := appendReview(t, c.next, complete, Verified)
	_, conflict := appendReview(t, v.Selection.History, before, Partial)
	for _, data := range [][]byte{complete[:len(complete)-1], extra, conflict, complete} {
		if err := root.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(data, complete) {
			current := func() (RecoveredAppendAccess, error) { return c.access, nil }
			want, err := v.ReviewRecoveredAppend(c.raw, current)
			if err != nil || len(want) == 0 {
				t.Fatal("matching append refused", err)
			}
			received, prefix, next := c.received(t)
			if got, err := received.ReviewReceivedAppend(prefix, next, current); err != nil || !bytes.Equal(got, want) {
				t.Fatal("received capsules disagreed on the matching append", err)
			}
		} else {
			c.refuse(t)
		}
		if !bytes.Equal(read(), data) {
			t.Fatal("diagnosis changed the attempt")
		}
	}
}

func TestRecoveredAppendRejectsSubstitution(t *testing.T) {
	c := recoveredAppendFixture(t, Quarantine, Verified, Applied)
	prefix := c.view.Selection.History
	if _, err := Record(c.view.Directory, prefix, c.access.Proposed); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*recoveredAppendCase){
		"wrong head":       func(b *recoveredAppendCase) { b.access.NextHeadSHA256 = c.access.IncidentSHA256 },
		"wrong pin":        func(b *recoveredAppendCase) { b.access.NextCapsuleSHA256 = c.access.CapsuleSHA256 },
		"prefix receipt":   func(b *recoveredAppendCase) { b.view.Selection.History = c.next },
		"disclosure":       func(b *recoveredAppendCase) { b.access.Disclosure = WithCommitments },
		"missing decision": func(b *recoveredAppendCase) { b.view.Basis.Records = nil },
		"wrong anchor":     func(b *recoveredAppendCase) { b.view.Basis.Trust.ExpectedNext.NextSequence++ },
		"replaced object":  func(b *recoveredAppendCase) { b.view.Request.Trust.Expected.Artifact.ObjectID = "another" },
		"revoked approval": func(b *recoveredAppendCase) { b.view.Request.Grant.Revoked = true },
		"revoked signer":   func(b *recoveredAppendCase) { b.view.Trust.Snapshot.Status = capsule.Revoked },
		"proposal":         func(b *recoveredAppendCase) { b.access.Proposed.EvidenceSHA256 = fingerprint([]byte("other")) },
	} {
		t.Run(name, func(t *testing.T) { b := c; edit(&b); b.refuse(t) })
	}
	// Each alternative has a valid signature and a matching digest.
	late := c
	late.view.Capsule = c.sign(t, prefix, c.next.at+1, true)
	late.access.CapsuleSHA256 = fingerprint(late.view.Capsule)
	late.refuse(t)
	fork := c.access.Proposed
	fork.EvidenceSHA256 = fingerprint([]byte("alternate verification"))
	other, _, err := advance(prefix, fork)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"early":                              c.sign(t, c.next, c.next.at-1, true),
		"future":                             c.sign(t, c.next, c.next.at+11, true),
		"commitments":                        c.sign(t, c.next, c.next.at, false),
		"same status on a different history": c.sign(t, other, other.at, true),
		"prefix":                             c.view.Capsule,
	} {
		t.Run(name, func(t *testing.T) {
			b := c
			b.raw, b.access.NextCapsuleSHA256 = raw, fingerprint(raw)
			b.refuse(t)
		})
	}
}

func TestRecoveredAppendRechecksAuthority(t *testing.T) {
	c := recoveredAppendFixture(t, Isolate, Applied)
	if _, err := Record(c.view.Directory, c.view.Selection.History, c.access.Proposed); err != nil {
		t.Fatal(err)
	}
	if data, err := c.view.ReviewRecoveredAppend(c.raw, nil); err != ErrProjection || data != nil {
		t.Fatal("review without independent grant")
	}
	for _, invalid := range [][]byte{nil, make([]byte, capsule.MaxBytes+1)} {
		data, err := c.view.ReviewRecoveredAppend(invalid, func() (RecoveredAppendAccess, error) {
			t.Fatal("unbounded input reached authorization")
			return c.access, nil
		})
		if err != ErrProjection || data != nil {
			t.Fatal("bad capsule length")
		}
	}
	for _, change := range []string{"revoked", "new head", "new capsule", "new peer selection", "expired"} {
		t.Run(change, func(t *testing.T) {
			v, g := c.view, c.access
			now := c.next.at + 10
			v.Reader, v.Selection.Peer = reviewReader(t, c.next.plan.Identity, func() time.Time { return time.Unix(now, 0) })
			calls := 0
			current := func() (RecoveredAppendAccess, error) {
				calls++
				if calls == 2 {
					switch change {
					case "revoked":
						return g, ErrApproval
					case "new head":
						g.NextHeadSHA256 = g.HeadSHA256
					case "new capsule":
						g.NextCapsuleSHA256 = g.CapsuleSHA256
					case "new peer selection":
						if _, err := v.Reader.Refresh(t.Context()); err != nil {
							t.Fatal(err)
						}
					case "expired":
						now = v.Trust.Snapshot.FreshUntil
					}
				}
				return g, nil
			}
			data, err := v.ReviewRecoveredAppend(c.raw, current)
			if calls != 2 || err != ErrProjection || data != nil {
				t.Fatal("changed authority released a display", err)
			}
			v, prefix, next := c.received(t)
			g, calls, now = c.access, 0, c.next.at+10
			v.Reader, v.Selection.Peer = reviewReader(t, c.next.plan.Identity, func() time.Time { return time.Unix(now, 0) })
			data, err = v.ReviewReceivedAppend(prefix, next, current)
			if calls != 2 || err != ErrProjection || data != nil {
				t.Fatal("changed authority released a received display", err)
			}
		})
	}
	// No later callback may undo a temporary change to borrowed capsule bytes.
	for at := 1; at <= 4; at++ {
		v, raw := c.view, bytes.Clone(c.raw)
		calls := 0
		check := func() {
			calls++
			if calls == at || calls == at+1 {
				raw[0] ^= 1
			}
		}
		active := false
		v.Reader, v.Selection.Peer = reviewReader(t, c.next.plan.Identity, func() time.Time {
			if active {
				check()
			}
			return time.Unix(c.next.at+10, 0)
		})
		active = true
		data, err := v.ReviewRecoveredAppend(raw, func() (RecoveredAppendAccess, error) { check(); return c.access, nil })
		if calls != at || err != ErrProjection || data != nil {
			t.Fatal("changed successor reached a later authorization or display", at, calls, err)
		}
	}
}
