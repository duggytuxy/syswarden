package feedreview

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/fleetregistry"
	"syswarden-core/peerread"
)

func reviewKey(t *testing.T) (*ecdsa.PrivateKey, [91]byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key, [91]byte(der)
}

func reviewSign(t *testing.T, key *ecdsa.PrivateKey, digest [32]byte) []byte {
	t.Helper()
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func reviewRef(name string) v5.RateReference {
	return v5.RateReference{Ref: name, SHA256: fingerprint([]byte(name))}
}

type reviewCase struct {
	duringPeerRead        func()
	now                   time.Time
	reader                *peerread.Reader
	rows                  []peerread.Row
	grant                 Grant
	packet                Packet
	manifest              v5.FeedSnapshot
	distributor, approver *ecdsa.PrivateKey
}

// Use admitted members with no telemetry. The private view must never
// promote the signed publisher statement into a claim of live enforcement.
func (c *reviewCase) enroll(t *testing.T, otherConsumers ...v5.NodeIdentity) {
	t.Helper()
	s := c.grant.Selection
	g := v5.NodeRegistryGeneration{Schema: v5.NodeRegistryGenerationSchema, GenerationID: "generation", AuthorityID: "registry", LineageID: "lineage", Policy: reviewRef("policy"), ClientTrust: reviewRef("bundle"), Administration: reviewRef("admin")}
	gr, err := g.Reference()
	if err != nil {
		t.Fatal(err)
	}
	members := []v5.NodeAdmissionMember{{Identity: s.Publisher, Status: "active"}, {Identity: s.Consumer, Status: "active"}}
	for _, id := range otherConsumers {
		members = append(members, v5.NodeAdmissionMember{Identity: id, Status: "active"})
	}
	registry, err := v5.BuildNodeAdmissionRegistry("registry", v5.NodeAdmissionRegistryBinding{Registry: gr, Policy: g.Policy}, members)
	if err != nil {
		t.Fatal(err)
	}
	cp := v5.NodeRegistryCheckpoint{Schema: v5.NodeRegistryCheckpointSchema, CheckpointID: "first", AuthorityID: g.AuthorityID, LineageID: g.LineageID, Sequence: "1", PreviousSHA256: strings.Repeat("0", 64), Generation: gr, Snapshot: registry.Reference(), State: "active"}
	cr, err := cp.Reference()
	if err != nil {
		t.Fatal(err)
	}
	_, collector := reviewKey(t)
	a := peerread.Authorization{
		Trust: peerread.Trust{Revision: s.PeerRevision, Scope: s.Scope, CollectorID: "collector", CollectorKey: collector,
			ValidFrom: c.now.Add(-time.Hour), ValidUntil: c.now.Add(time.Hour), MaxReportAge: peerread.MaxAge,
			Expected: v5.NodeRegistryContinuityContext{AuthorityID: g.AuthorityID, LineageID: g.LineageID, Generation: gr, Checkpoint: cr}},
		Snapshot: fleetregistry.Snapshot{Generation: g, Checkpoint: cp, Registry: registry},
	}
	for _, member := range members {
		a.Peers = append(a.Peers, peerread.Peer{Member: v5.NodeStateInventoryMember{Identity: member.Identity}})
	}
	c.reader, err = peerread.New(func() (peerread.Authorization, error) { return a, nil }, func() time.Time {
		if c.duringPeerRead != nil {
			c.duringPeerRead()
		}
		return c.now
	},
		func(context.Context, v5.NodeIdentity) (peerread.Report, error) {
			t.Error("unexpected remote read")
			return peerread.Report{}, peerread.ErrDisconnected
		}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.rows, err = c.reader.Refresh(t.Context())
	if err != nil || len(c.rows) != len(members) {
		t.Fatal("missing peer selection", err)
	}
}

func newReview(t *testing.T) *reviewCase {
	t.Helper()
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	c := &reviewCase{now: at}
	s := &c.grant.Selection
	*s = Selection{
		Publisher: v5.NodeIdentity{ClusterID: "lab", NodeID: "publisher", Epoch: "first"},
		Consumer:  v5.NodeIdentity{ClusterID: "lab", NodeID: "consumer", Epoch: "first"},
		Scope:     reviewRef("selection"), SourceSHA256: reviewRef("source").SHA256, ConfigSHA256: reviewRef("config").SHA256,
		ProvenanceSHA256: reviewRef("composition").SHA256,
		Revision:         7, PeerRevision: 2, Epoch: 3, IPv4: true, IPv6: true, MaxAgeSeconds: 600,
		ValidFrom: at.Unix() - 1000, ValidUntil: at.Unix() + 600,
		PreviousGeneration: 1, PreviousSHA256: reviewRef("checkpoint").SHA256, PreviousObservedAt: at.Unix() - 90,
	}
	c.distributor, s.DistributionKey = reviewKey(t)
	c.approver, s.ApprovalKey = reviewKey(t)
	actor := func(role string) Actor { return Actor{SubjectSHA256: reviewRef(role).SHA256, Role: role, StepUp: true} }
	c.grant.Viewer = Actor{SubjectSHA256: reviewRef("reader").SHA256, Role: "read-only"}
	c.grant.Approval = Approval{Proposer: actor("supervisor"), Approver: actor("approver"), Executor: actor("admin"), Revision: s.Revision, ApprovedAt: at.Unix() - 5, Until: at.Unix() + 120}
	c.manifest = v5.FeedSnapshot{Publisher: s.Publisher, Scope: s.Scope, SourceSHA256: s.SourceSHA256, ConfigSHA256: s.ConfigSHA256, ProvenanceSHA256: s.ProvenanceSHA256,
		KeySHA256: fingerprint(s.DistributionKey[:]), Epoch: s.Epoch, Generation: 2, PreviousSHA256: s.PreviousSHA256, ObservedAt: at.Unix() - 10, ExpiresAt: at.Unix() + 100}
	c.packet.Parts = [][]byte{[]byte("1.1.1.1\n8.8.8.0/24\n"), []byte("2400:1::/64\n2400:2::1\n")}
	for i, family := range []string{"ipv4", "ipv6"} {
		data := c.packet.Parts[i]
		c.manifest.Parts = append(c.manifest.Parts, v5.FeedPart{Family: family, Size: len(data), SHA256: fingerprint(data)})
	}
	c.enroll(t)
	c.publish(t)
	c.approve(t)
	return c
}

func (c *reviewCase) publish(t *testing.T) {
	t.Helper()
	wire, err := v5.EncodeFeedSnapshot(c.manifest)
	if err != nil {
		t.Fatal(err)
	}
	c.packet.Manifest = wire
	c.packet.Signature = reviewSign(t, c.distributor, ManifestDigest(wire))
}

func (c *reviewCase) approve(t *testing.T) {
	t.Helper()
	a := &c.grant.Approval
	preview, err := PreviewSHA256(c.grant.Selection, c.packet.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	a.PreviewSHA256 = preview
	digest, err := ApprovalDigest(*a)
	if err != nil {
		t.Fatal(err)
	}
	a.Signature = reviewSign(t, c.approver, digest)
}

func (c *reviewCase) read() (View, error) {
	return Read(c.reader, c.rows[0], c.rows[1], func() (Grant, error) { return c.grant, nil }, c.packet)
}

func reject(t *testing.T, c *reviewCase) {
	t.Helper()
	if got, err := c.read(); !errors.Is(err, ErrUnavailable) || got != (View{}) {
		t.Fatal("unexpected disclosure", err)
	}
}

func TestFeedOfflineRead(t *testing.T) {
	c := newReview(t)
	v, err := c.read()
	if err != nil || v.Revision != 7 || v.Generation != 2 || !v.IPv4 || !v.IPv6 || v.At != c.now ||
		v.Until != c.now.Add(peerread.MaxAge) || v.Verified != "signature_and_bytes" ||
		v.Applied != "unknown" || v.Enforced != "unknown" || v.Fetched != "unknown" || v.PreviewSHA256 != c.grant.Approval.PreviewSHA256 {
		t.Fatal("incorrect private status", err)
	}
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"publisher", "consumer", c.grant.Selection.SourceSHA256, c.grant.Approval.Proposer.SubjectSHA256, string(c.packet.Parts[0])} {
		if strings.Contains(string(data), private) {
			t.Fatal("private detail in view")
		}
	}
	if again, err := c.read(); err != nil || again != v {
		t.Fatal("read changed a pending preview")
	}
	c.grant.Selection.PreviousGeneration = v.Generation
	c.grant.Selection.PreviousSHA256 = fingerprint(c.packet.Manifest)
	c.grant.Selection.PreviousObservedAt = c.manifest.ObservedAt
	reject(t, c)
}

func TestFeedBootstrapAndFamilyChoice(t *testing.T) {
	for i := range 2 {
		c := newReview(t)
		s := &c.grant.Selection
		s.IPv4, s.IPv6 = i == 0, i == 1
		s.PreviousGeneration, s.PreviousSHA256, s.PreviousObservedAt = 0, "", 0
		c.manifest.Generation, c.manifest.PreviousSHA256 = 1, ""
		c.manifest.Parts, c.packet.Parts = c.manifest.Parts[i:i+1], c.packet.Parts[i:i+1]
		c.publish(t)
		reject(t, c)
		c.approve(t)
		if v, err := c.read(); err != nil || v.IPv4 != s.IPv4 || v.IPv6 != s.IPv6 || v.Generation != 1 {
			t.Fatal("wrong initial family", err)
		}
	}
}

func TestFeedSignedSubstitution(t *testing.T) {
	for name, change := range map[string]func(*reviewCase){
		"wrong publisher":       func(c *reviewCase) { c.manifest.Publisher.Epoch = "replacement" },
		"wrong scope":           func(c *reviewCase) { c.manifest.Scope.Ref = "another" },
		"another source":        func(c *reviewCase) { c.manifest.SourceSHA256 = reviewRef("other").SHA256 },
		"changed configuration": func(c *reviewCase) { c.manifest.ConfigSHA256 = reviewRef("other").SHA256 },
		"different composition": func(c *reviewCase) { c.manifest.ProvenanceSHA256 = reviewRef("other").SHA256 },
		"different key":         func(c *reviewCase) { c.manifest.KeySHA256 = reviewRef("other").SHA256 },
		"old epoch":             func(c *reviewCase) { c.manifest.Epoch-- },
		"new epoch":             func(c *reviewCase) { c.manifest.Epoch++ },
		"generation gap":        func(c *reviewCase) { c.manifest.Generation++ },
		"fork":                  func(c *reviewCase) { c.manifest.PreviousSHA256 = reviewRef("branch").SHA256 },
		"old observation":       func(c *reviewCase) { c.manifest.ObservedAt = c.grant.Selection.PreviousObservedAt },
		"age policy": func(c *reviewCase) {
			c.manifest.ExpiresAt = c.manifest.ObservedAt + c.grant.Selection.MaxAgeSeconds + 1
		},
		"lost family": func(c *reviewCase) { c.manifest.Parts = c.manifest.Parts[:1]; c.packet.Parts = c.packet.Parts[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			c := newReview(t)
			change(c)
			c.publish(t)
			if p, err := PreviewSHA256(c.grant.Selection, c.packet.Manifest); err == nil || p != "" {
				t.Fatal("unexpected preview")
			}
			reject(t, c)
		})
	}
}

func TestFeedContentAndAuthority(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *reviewCase){
		"truncated part":         func(_ *testing.T, c *reviewCase) { c.packet.Parts[0] = c.packet.Parts[0][:1] },
		"substituted part":       func(_ *testing.T, c *reviewCase) { c.packet.Parts[1][0] ^= 1 },
		"reordered parts":        func(_ *testing.T, c *reviewCase) { slices.Reverse(c.packet.Parts) },
		"unlisted part":          func(_ *testing.T, c *reviewCase) { c.packet.Parts = append(c.packet.Parts, nil) },
		"missing part":           func(_ *testing.T, c *reviewCase) { c.packet.Parts = c.packet.Parts[1:] },
		"changed manifest":       func(_ *testing.T, c *reviewCase) { c.packet.Manifest = append(c.packet.Manifest, ' ') },
		"missing signature":      func(_ *testing.T, c *reviewCase) { c.packet.Signature = nil },
		"oversized signature":    func(_ *testing.T, c *reviewCase) { c.packet.Signature = make([]byte, 73) },
		"approval as signature":  func(_ *testing.T, c *reviewCase) { c.packet.Signature = c.grant.Approval.Signature },
		"other signer":           func(t *testing.T, c *reviewCase) { c.distributor, _ = reviewKey(t); c.publish(t) },
		"unapproved replacement": func(t *testing.T, c *reviewCase) { c.manifest.ExpiresAt++; c.publish(t) },
		"changed local policy":   func(_ *testing.T, c *reviewCase) { c.grant.Selection.MaxAgeSeconds-- },
		"changed peer grant":     func(_ *testing.T, c *reviewCase) { c.grant.Selection.PeerRevision++ },
		"no viewer":              func(_ *testing.T, c *reviewCase) { c.grant.Viewer = Actor{} },
		"unknown role":           func(_ *testing.T, c *reviewCase) { c.grant.Viewer.Role = "auditor" },
		"no step up":             func(_ *testing.T, c *reviewCase) { c.grant.Viewer.Role = "admin" },
		"wrong target":           func(_ *testing.T, c *reviewCase) { c.grant.Selection.Consumer.NodeID = "other" },
		"swapped peers":          func(_ *testing.T, c *reviewCase) { slices.Reverse(c.rows) },
		"expired manifest":       func(t *testing.T, c *reviewCase) { c.manifest.ExpiresAt = c.now.Unix(); c.publish(t); c.approve(t) },
		"future observation": func(t *testing.T, c *reviewCase) {
			c.manifest.ObservedAt = c.now.Unix() + 1
			c.publish(t)
			c.approve(t)
		},
		"prior approval": func(t *testing.T, c *reviewCase) {
			c.grant.Approval.ApprovedAt = c.manifest.ObservedAt - 1
			c.approve(t)
		},
	} {
		t.Run(name, func(t *testing.T) { c := newReview(t); change(t, c); reject(t, c) })
	}
}

func TestFeedReviewWindow(t *testing.T) {
	for _, name := range []string{"policy", "approval", "manifest", "membership"} {
		t.Run(name, func(t *testing.T) {
			// Keep the one-nanosecond boundary independent of machine speed.
			synctest.Test(t, func(t *testing.T) {
				c := newReview(t)
				deadline := c.now.Add(15 * time.Second)
				switch name {
				case "policy":
					c.grant.Selection.ValidUntil = deadline.Unix()
				case "approval":
					c.grant.Approval.Until = deadline.Unix()
				case "manifest":
					c.manifest.ExpiresAt = deadline.Unix()
					c.publish(t)
				case "membership":
					deadline = c.now.Add(peerread.MaxAge)
				}
				c.approve(t)
				c.now = deadline.Add(-time.Nanosecond)
				if v, err := c.read(); err != nil || v.Until != deadline {
					t.Fatal("wrong exclusive deadline", err)
				}
				c.now = deadline
				reject(t, c)
			})
		})
	}
}

func TestFeedReauthorizeAfterVerification(t *testing.T) {
	for _, name := range []string{"withdrawn", "viewer", "change", "expiry", "revoked step-up", "clock rollback", "replacement approval"} {
		t.Run(name, func(t *testing.T) {
			c := newReview(t)
			calls := 0
			current := func() (Grant, error) {
				calls++
				if calls == 2 {
					switch name {
					case "withdrawn":
						return Grant{}, ErrUnavailable
					case "viewer":
						c.grant.Viewer.SubjectSHA256 = reviewRef("new-reader").SHA256
					case "change":
						c.grant.Selection.Revision++
					case "expiry":
						c.now = c.now.Add(time.Second)
					case "revoked step-up":
						c.grant.Approval.Executor.StepUp = false
					case "clock rollback":
						c.now = c.now.Add(-time.Nanosecond)
					case "replacement approval":
						c.grant.Approval.Until--
						c.approve(t)
					}
				}
				return c.grant, nil
			}
			if name == "expiry" {
				c.manifest.ExpiresAt = c.now.Unix() + 1
				c.publish(t)
				c.approve(t)
			}
			got, err := Read(c.reader, c.rows[0], c.rows[1], current, c.packet)
			if calls != 2 || !errors.Is(err, ErrUnavailable) || got != (View{}) {
				t.Fatal("authority changed during read", err)
			}
		})
	}
}

func TestFeedViewRoles(t *testing.T) {
	c := newReview(t)
	expected, err := c.read()
	if err != nil {
		t.Fatal(err)
	}
	for _, viewer := range []Actor{c.grant.Approval.Proposer, c.grant.Approval.Approver, c.grant.Approval.Executor} {
		c.grant.Viewer = viewer
		if got, err := c.read(); err != nil || got != expected {
			t.Fatal("inconsistent status", err)
		}
	}
	if v, err := Read(c.reader, c.rows[0], c.rows[1], nil, c.packet); v != (View{}) || !errors.Is(err, ErrUnavailable) {
		t.Fatal("missing local authority")
	}
}

func TestFeedApprovalBindsConsumerAndCheckpoint(t *testing.T) {
	c := newReview(t)
	for _, alter := range []func(*Selection){
		func(s *Selection) { s.Consumer.NodeID = "other" },
		func(s *Selection) { s.PreviousObservedAt-- },
		func(s *Selection) { s.PeerRevision++ },
		func(s *Selection) { s.ValidUntil-- },
		func(s *Selection) { _, s.ApprovalKey = reviewKey(t) },
	} {
		s := c.grant.Selection
		alter(&s)
		other, err := PreviewSHA256(s, c.packet.Manifest)
		if err != nil || other == c.grant.Approval.PreviewSHA256 || verifyApproval(c.grant.Approval, other, s.Revision, c.now, s.ApprovalKey) == nil {
			t.Fatal("approval transferable between selections", err)
		}
	}
}
