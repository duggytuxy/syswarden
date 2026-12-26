package response

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/fleetregistry"
	"syswarden-core/peerread"
)

// Use the actual registry reader with an enrolled node and no live report.
// Historical proof must remain independent of current reachability.
func reviewReader(t *testing.T, id v5.NodeIdentity, now func() time.Time) (*peerread.Reader, peerread.Row) {
	t.Helper()
	a := reviewAuthorization(t, id)
	reader, err := peerread.New(func() (peerread.Authorization, error) { return a, nil }, now,
		func(context.Context, v5.NodeIdentity) (peerread.Report, error) {
			return peerread.Report{}, peerread.ErrDisconnected
		}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := reader.Refresh(t.Context())
	if err != nil || len(rows) != 1 {
		t.Fatal("missing peer selection", err)
	}
	return reader, rows[0]
}

func reviewAuthorization(t *testing.T, id v5.NodeIdentity) peerread.Authorization {
	t.Helper()
	ref := func(s string) v5.RateReference { return v5.RateReference{Ref: s, SHA256: fingerprint([]byte(s))} }
	g := v5.NodeRegistryGeneration{Schema: v5.NodeRegistryGenerationSchema, GenerationID: "generation", AuthorityID: "registry", LineageID: "lineage", Policy: ref("policy"), ClientTrust: ref("bundle"), Administration: ref("admin")}
	gr, err := g.Reference()
	if err != nil {
		t.Fatal(err)
	}
	members := []v5.NodeAdmissionMember{{Identity: id, Status: "active"}}
	registry, err := v5.BuildNodeAdmissionRegistry("registry", v5.NodeAdmissionRegistryBinding{Registry: gr, Policy: g.Policy}, members)
	if err != nil {
		t.Fatal(err)
	}
	cp := v5.NodeRegistryCheckpoint{Schema: v5.NodeRegistryCheckpointSchema, CheckpointID: "first", AuthorityID: g.AuthorityID, LineageID: g.LineageID, Sequence: "1", PreviousSHA256: strings.Repeat("0", 64), Generation: gr, Snapshot: registry.Reference(), State: "active"}
	cr, err := cp.Reference()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	current := time.Unix(testStart, 0).UTC()
	a := peerread.Authorization{
		Trust: peerread.Trust{Revision: 7, Scope: ref("read"), CollectorID: "collector", CollectorKey: [91]byte(der),
			ValidFrom: current, ValidUntil: current.Add(24 * time.Hour), MaxReportAge: peerread.MaxAge,
			Expected: v5.NodeRegistryContinuityContext{AuthorityID: g.AuthorityID, LineageID: g.LineageID, Generation: gr, Checkpoint: cr}},
		Snapshot: fleetregistry.Snapshot{Generation: g, Checkpoint: cp, Registry: registry},
		Peers:    []peerread.Peer{{Member: v5.NodeStateInventoryMember{Identity: id}}},
	}
	return a
}

type reviewCase struct {
	dir     *os.File
	reader  *peerread.Reader
	item    Selection
	access  ReviewAccess
	request Request
	trust   capsule.Trust
	raw     []byte
}

func (c reviewCase) read() ([]byte, error) {
	return ReviewEvidence(c.dir, c.reader, c.item, c.access, c.request, c.trust, c.raw)
}

func newReview(t *testing.T, kind string, disclosure Disclosure, events ...Event) reviewCase {
	t.Helper()
	d := privateDir(t, "")
	q := attempt(t, kind)
	r, err := Begin(d, q, q.Inspection.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		r, err = Record(d, r, observe(r, event))
		if err != nil {
			t.Fatal(err)
		}
	}
	return signedReview(t, d, q, r, disclosure)
}

func reviewSigningTrust(t *testing.T, e capsule.Evidence, at int64) (capsule.Trust, ed25519.PrivateKey) {
	t.Helper()
	root, rootKey := testKey(t)
	signer, private := testKey(t)
	snap := capsule.Snapshot{Identity: e.Identity, Scope: e.Scope, Signer: signer, Generation: 1, NotBefore: testStart,
		NotAfter: at + 200, AsOf: testStart, FreshUntil: at + 60, Status: capsule.Active}
	message, err := capsule.SnapshotSigningMessage(snap)
	if err != nil {
		t.Fatal(err)
	}
	trust := capsule.Trust{Root: root, Snapshot: snap, SnapshotSHA256: fingerprint(message), Signature: ed25519.Sign(rootKey, message)}
	return trust, private
}

func signedReview(t *testing.T, d *os.File, q Request, r Receipt, disclosure Disclosure) reviewCase {
	t.Helper()
	e, err := r.Evidence(disclosure == RedactedOnly)
	if err != nil {
		t.Fatal(err)
	}
	at := r.at + 10
	trust, private := reviewSigningTrust(t, e, at)
	raw, err := capsule.Sign(e, trust, r.at+1, private)
	if err != nil {
		t.Fatal(err)
	}
	reader, row := reviewReader(t, e.Identity, func() time.Time { return time.Unix(at, 0).UTC() })
	access := ReviewAccess{ScopeSHA256: fingerprint([]byte("read")), FrameRevision: 12, PeerRevision: 7, ValidFrom: at - 10, ValidUntil: at + 100,
		ApprovalSHA256: r.ApprovalDigest(), HeadSHA256: r.Head(), CapsuleSHA256: fingerprint(raw), Disclosure: disclosure}
	return reviewCase{privateDir(t, d.Name()), reader, Selection{Peer: row, History: r}, access, q, trust, raw}
}

func TestReviewEvidenceHistory(t *testing.T) {
	for _, tc := range []struct {
		kind                           string
		disclosure                     Disclosure
		events                         []Event
		history, observation, rollback string
		complete                       bool
	}{
		{Block, WithCommitments, nil, "pending", "missing", "not_applicable", false},
		{Quarantine, RedactedOnly, []Event{Applied}, "applied", "redacted", "not_applicable", false},
		{Quarantine, WithCommitments, []Event{Applied, Verified}, "verified", "present", "not_applicable", true},
		{Block, WithCommitments, []Event{Applied, Verified, Expired}, "expired", "present", "not_applicable", true},
		{Block, WithCommitments, []Event{Applied, RollbackStarted}, "partial", "present", "missing", false},
		{Isolate, RedactedOnly, []Event{Applied, RollbackStarted, Failed}, "failed", "redacted", "missing", false},
		{Isolate, RedactedOnly, []Event{Applied, RollbackStarted, RolledBack}, "rolled_back", "redacted", "redacted", false},
		{Block, WithCommitments, []Event{Applied, Verified, Expired, RollbackStarted, RolledBack}, "rolled_back", "present", "present", true},
	} {
		t.Run(tc.kind+"/"+tc.history, func(t *testing.T) {
			c := newReview(t, tc.kind, tc.disclosure, tc.events...)
			data, err := c.read()
			if err != nil {
				t.Fatal(err)
			}
			r := c.item.History
			var proof responseProof
			if len(data) > 2048 || json.Unmarshal(data, &proof) != nil || proof.History != tc.history || proof.Kind != tc.kind ||
				proof.Observation != tc.observation || proof.Rollback != tc.rollback || proof.Complete != tc.complete ||
				proof.ApprovalUntil != r.deadline || proof.EffectUntil != r.plan.EffectExpiresAt ||
				proof.Until != c.trust.Snapshot.FreshUntil || proof.At != r.at+10 {
				t.Fatal("incorrect historical status")
			}
			for _, secret := range []string{r.plan.Address, r.plan.Scope.TargetRef, r.plan.Artifact.ObjectID,
				r.observed.EvidenceSHA256, r.plan.BeforeSHA256, r.plan.AfterSHA256, r.approvalHash, c.access.CapsuleSHA256, c.request.Grant.ApproverID} {
				if secret != "" && bytes.Contains(data, []byte(secret)) {
					t.Fatal("private detail in proof")
				}
			}
			frame, err := ProjectInvestigation(c.access.ScopeSHA256, c.access.FrameRevision, time.Unix(proof.At, 0), []Selection{c.item})
			var view investigation
			if err != nil || json.Unmarshal(frame, &view) != nil || len(view.Rows) != 1 {
				t.Fatal("view unavailable", err)
			}
			row := view.Rows[0]
			if proof.Scope != view.Scope || proof.Revision != view.Revision || proof.Head != row.Head || proof.Incident != row.Incident ||
				proof.Cluster != row.Cluster || proof.Node != row.Node || proof.Epoch != row.Epoch || proof.Attempt != row.Attempt ||
				proof.Action != row.Action || proof.History != row.History || row.Report != v5.Unavailable || row.Reachability != "unknown" {
				t.Fatal("history crossed scope or upgraded an unavailable peer")
			}
		})
	}
}

func TestReviewEvidenceRejectsMismatch(t *testing.T) {
	for name, change := range map[string]func(*reviewCase){
		"viewer":           func(c *reviewCase) { c.access.ScopeSHA256 = fingerprint(nil) },
		"grant":            func(c *reviewCase) { c.access.PeerRevision++ },
		"frame":            func(c *reviewCase) { c.access.FrameRevision = 0 },
		"future":           func(c *reviewCase) { c.access.ValidFrom += 11 },
		"expiry":           func(c *reviewCase) { c.access.ValidUntil = c.access.ValidFrom + 10 },
		"head":             func(c *reviewCase) { c.access.HeadSHA256 = fingerprint(nil) },
		"approval":         func(c *reviewCase) { c.access.ApprovalSHA256 = fingerprint(nil) },
		"pin":              func(c *reviewCase) { c.access.CapsuleSHA256 = fingerprint(nil) },
		"disclosure":       func(c *reviewCase) { c.access.Disclosure = WithCommitments },
		"unspecified":      func(c *reviewCase) { c.access.Disclosure = "" },
		"wrong receipt":    func(c *reviewCase) { c.item.History.at-- },
		"wrong peer":       func(c *reviewCase) { c.item.Peer = peerread.Row{} },
		"trust":            func(c *reviewCase) { c.trust.SnapshotSHA256 = fingerprint(nil) },
		"signature":        func(c *reviewCase) { c.raw[len(c.raw)-1] ^= 1; c.access.CapsuleSHA256 = fingerprint(c.raw) },
		"limit":            func(c *reviewCase) { c.raw = make([]byte, capsule.MaxBytes+1) },
		"approval revoked": func(c *reviewCase) { c.request.Grant.Revoked = true },
	} {
		t.Run(name, func(t *testing.T) {
			c := newReview(t, Block, RedactedOnly, Applied, Verified)
			change(&c)
			if raw, err := c.read(); err != ErrProjection || raw != nil {
				t.Fatal("released a mismatched review", err)
			}
		})
	}
}

func TestReviewEvidenceSecondAuthorization(t *testing.T) {
	c := newReview(t, Block, WithCommitments, Applied)
	at := c.item.History.at + 10
	c.access.ValidUntil = at + 1
	now := at
	var advance bool
	c.reader, c.item.Peer = reviewReader(t, c.item.History.plan.Identity, func() time.Time {
		v := time.Unix(now, 0).UTC()
		if advance {
			now++
		}
		return v
	})
	data, err := c.read()
	var proof responseProof
	if err != nil || json.Unmarshal(data, &proof) != nil || proof.Until != c.access.ValidUntil {
		t.Fatal("viewer deadline lost", err)
	}
	advance = true
	if raw, err := c.read(); err != ErrProjection || raw != nil || now != at+2 {
		t.Fatal("authorization expired during review", err)
	}
}

func TestReviewEvidenceBorrowedInputs(t *testing.T) {
	for name, buffer := range map[string]func(reviewCase) []byte{
		"document":           func(c reviewCase) []byte { return c.request.Document },
		"plan signature":     func(c reviewCase) []byte { return c.request.PlanSignature },
		"plan signer":        func(c reviewCase) []byte { return c.request.Trust.PublicKey },
		"approval signature": func(c reviewCase) []byte { return c.request.ApprovalSignature },
		"grant key":          func(c reviewCase) []byte { return c.request.Grant.PublicKey },
		"evidence root":      func(c reviewCase) []byte { return c.trust.Root },
		"evidence signer":    func(c reviewCase) []byte { return c.trust.Snapshot.Signer },
		"snapshot signature": func(c reviewCase) []byte { return c.trust.Signature },
		"capsule":            func(c reviewCase) []byte { return c.raw },
	} {
		for stage, changeAt := range map[string]int{"before replay": 1, "after replay": 2} {
			t.Run(name+"/"+stage, func(t *testing.T) {
				c := newReview(t, Block, WithCommitments, Applied, Verified)
				data := buffer(c)
				if changeAt == 1 {
					// The first callback restores valid bytes. Replay must still
					// use the invalid input presented at entry.
					data[0] ^= 1
				}
				calls := 0
				reviewing := false
				c.reader, c.item.Peer = reviewReader(t, c.item.History.plan.Identity, func() time.Time {
					if reviewing {
						calls++
						if calls == changeAt {
							data[0] ^= 1
						}
					}
					return time.Unix(c.item.History.at+10, 0).UTC()
				})
				reviewing = true
				if proof, err := c.read(); err != ErrProjection || proof != nil || calls != changeAt {
					t.Fatalf("changed input reached disclosure or another authorization: calls=%d, error=%v", calls, err)
				}
			})
		}
	}
}

func TestReviewEvidenceBoundsBeforeAuthorization(t *testing.T) {
	c := newReview(t, Quarantine, RedactedOnly, Applied)
	calls := 0
	c.reader, c.item.Peer = reviewReader(t, c.item.History.plan.Identity, func() time.Time {
		calls++
		return time.Unix(c.item.History.at+10, 0).UTC()
	})
	calls = 0
	for name, change := range map[string]func(*reviewCase){
		"document":           func(c *reviewCase) { c.request.Document = make([]byte, MaxPlanBytes+1) },
		"plan signature":     func(c *reviewCase) { c.request.PlanSignature = nil },
		"plan signer":        func(c *reviewCase) { c.request.Trust.PublicKey = nil },
		"approval signature": func(c *reviewCase) { c.request.ApprovalSignature = nil },
		"grant key":          func(c *reviewCase) { c.request.Grant.PublicKey = nil },
		"evidence root":      func(c *reviewCase) { c.trust.Root = nil },
		"evidence signer":    func(c *reviewCase) { c.trust.Snapshot.Signer = nil },
		"snapshot signature": func(c *reviewCase) { c.trust.Signature = nil },
		"capsule":            func(c *reviewCase) { c.raw = make([]byte, capsule.MaxBytes+1) },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := c
			change(&invalid)
			if proof, err := invalid.read(); err != ErrProjection || proof != nil || calls != 0 {
				t.Fatal("invalid length reached peer authorization or disclosure")
			}
		})
	}
}

func TestReviewEvidenceSharedFrame(t *testing.T) {
	r := Receipt{head: strings.Repeat("b", 64), phase: Verified, deadline: testStart + 30,
		plan: Plan{Identity: v5.NodeIdentity{ClusterID: "lab", NodeID: "node", Epoch: "first"}, IncidentID: "incident", ActionID: "action", AttemptID: "attempt", Kind: Block, EffectExpiresAt: testStart + 50}}
	a := ReviewAccess{ScopeSHA256: strings.Repeat("a", 64), FrameRevision: 1}
	report := capsule.Report{Authentic: true, Observation: capsule.Redacted, RollbackResult: capsule.NotApplicable}
	got, err := json.Marshal(projectProof(a, r, report, testStart+20, testStart+60))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../../../testdata/contracts/v5-response-review.json")
	if err != nil || !bytes.Equal(append(got, '\n'), want) {
		t.Fatal("review projection changed", err)
	}
}

func TestReviewEvidenceRequiresIndependentKeysAndTime(t *testing.T) {
	c := newReview(t, Isolate, WithCommitments, Applied, Verified)
	r := c.item.History
	for _, key := range []ed25519.PublicKey{c.trust.Root, c.trust.Snapshot.Signer} {
		for _, plan := range []bool{false, true} {
			q := c.request
			if plan {
				q.Trust.PublicKey = key
			} else {
				q.Grant.PublicKey = key
			}
			if _, err := verifyReview(r, q, c.trust, c.raw, c.access.Disclosure, r.at+1); err == nil {
				t.Fatal("overlapping evidence and response keys")
			}
		}
	}
	// Independently valid evidence can still predate the final journal record.
	e, err := r.Evidence(false)
	if err != nil {
		t.Fatal(err)
	}
	root, rootKey := testKey(t)
	signer, private := testKey(t)
	snap := c.trust.Snapshot
	snap.Signer = signer
	msg, err := capsule.SnapshotSigningMessage(snap)
	if err != nil {
		t.Fatal(err)
	}
	c.trust = capsule.Trust{Root: root, Snapshot: snap, SnapshotSHA256: fingerprint(msg), Signature: ed25519.Sign(rootKey, msg)}
	for _, at := range []int64{r.at - 1, r.at} {
		c.raw, err = capsule.Sign(e, c.trust, at, private)
		if err != nil {
			t.Fatal(err)
		}
		c.access.CapsuleSHA256 = fingerprint(c.raw)
		if _, err := capsule.Verify(c.raw, e, c.trust, r.at+1); err != nil {
			t.Fatal(err)
		}
		got, err := c.read()
		if (err == nil) != (at == r.at) || (got != nil) != (at == r.at) {
			t.Fatal("incorrect signature time boundary", err)
		}
	}
}
