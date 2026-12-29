// Package feedreview exercises the proposed offline distribution contract.
// A successful read checks signed bytes and public networks. It never imports addresses,
// advances a checkpoint, grants a subscription or changes a local rule.
package feedreview

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

var ErrUnavailable = errors.New("feed review unavailable")

// Selection is the consumer's independently authorized policy and last
// committed checkpoint. Never populate it from a publisher's manifest.
// A new publisher epoch requires a separate, externally fenced enrollment.
type Selection struct {
	Publisher, Consumer                          v5.NodeIdentity
	Scope                                        v5.RateReference
	Revision, PeerRevision, Epoch                uint64
	SourceSHA256, ConfigSHA256, ProvenanceSHA256 string
	DistributionKey, ApprovalKey                 [91]byte
	IPv4, IPv6                                   bool
	ValidFrom, ValidUntil, MaxAgeSeconds         int64
	PreviousGeneration                           uint64
	PreviousSHA256                               string
	PreviousObservedAt                           int64
	// Omit the field for the original review without local exclusions.
	ProtectedSHA256 string `json:",omitempty"`
	// Preserve the original approval bytes when local ranges are absent.
	EntryLimits   FeedEntryLimits   `json:",omitzero"`
	AddressLimits FeedAddressLimits `json:",omitzero"`
}

// Packet is borrowed immutable input. Parts follow manifest order.
type Packet struct {
	Manifest, Signature []byte
	Parts               [][]byte
}

// ManifestDigest is the distribution signature input. Only sign canonical
// manifests produced by EncodeFeedSnapshot.
func ManifestDigest(wire []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("syswarden.feed-distribution.v1\x00"))
	h.Write(wire)
	return [32]byte(h.Sum(nil))
}

func fingerprint(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// PreviewSHA256 binds the proposed bytes to one consumer, both authority
// revisions, the exact policy and both keys. A digest alone grants no access.
// The approver reviews the decoded selection and manifest, never a URL.
func PreviewSHA256(s Selection, wire []byte) (string, error) {
	m, err := v5.DecodeFeedSnapshot(wire)
	if err != nil {
		return "", ErrUnavailable
	}
	return previewDigest(s, m, wire, nil)
}

func previewDigest(s Selection, m v5.FeedSnapshot, wire []byte, history []SignedManifest) (string, error) {
	domain := "syswarden.feed-preview.v1\x00"
	prior := s
	if len(history) > 0 {
		var ok bool
		prior, ok = s.follow(history)
		if !ok {
			return "", ErrUnavailable
		}
		domain = "syswarden.feed-catch-up.v1\x00"
	}
	if !prior.matches(m) {
		return "", ErrUnavailable
	}
	// Sign the original local checkpoint. The final manifest recursively
	// commits to the exact intervening documents through PreviousSHA256.
	data, err := json.Marshal(struct {
		Selection      Selection
		ManifestSHA256 string
	}{s, fingerprint(wire)})
	if err != nil {
		return "", ErrUnavailable
	}
	return fingerprint(append([]byte(domain), data...)), nil
}

func (s Selection) matches(m v5.FeedSnapshot) bool {
	if !s.EntryLimits.valid(s.IPv4, s.IPv6) || !s.AddressLimits.valid(s.IPv4, s.IPv6, s.EntryLimits) {
		return false
	}
	if s.ProtectedSHA256 != "" && !approvalPin(s.ProtectedSHA256) {
		return false
	}
	if s.Publisher != m.Publisher || s.Consumer.Validate() != nil || s.Consumer == s.Publisher ||
		s.Scope != m.Scope || s.Revision == 0 || s.Revision == math.MaxUint64 || s.PeerRevision == 0 || s.Epoch != m.Epoch ||
		s.SourceSHA256 != m.SourceSHA256 || s.ConfigSHA256 != m.ConfigSHA256 ||
		s.ProvenanceSHA256 != m.ProvenanceSHA256 || fingerprint(s.DistributionKey[:]) != m.KeySHA256 ||
		s.ValidFrom <= 0 || m.ObservedAt >= s.ValidUntil || s.ValidUntil > 253402300799 ||
		s.MaxAgeSeconds <= 0 || s.MaxAgeSeconds > 86400 || m.ObservedAt < s.ValidFrom ||
		m.ExpiresAt-m.ObservedAt > s.MaxAgeSeconds || s.PreviousGeneration != m.Generation-1 ||
		s.PreviousSHA256 != m.PreviousSHA256 || s.PreviousObservedAt < 0 ||
		(s.PreviousGeneration == 0) != (s.PreviousObservedAt == 0) || m.ObservedAt <= s.PreviousObservedAt {
		return false
	}
	return s.IPv4 == (m.Parts[0].Family == "ipv4") && s.IPv6 == (m.Parts[len(m.Parts)-1].Family == "ipv6")
}

const maxManifestSignatureBytes = 72

func verifyManifest(der [91]byte, wire, signature []byte) bool {
	if len(signature) == 0 || len(signature) > maxManifestSignatureBytes {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(der[:])
	key, ok := pub.(*ecdsa.PublicKey)
	h := ManifestDigest(wire)
	return err == nil && ok && key.Curve == elliptic.P256() && ecdsa.VerifyASN1(key, h[:], signature)
}

// FeedWindow already checked both keys against the membership registry.
// Verify the signature before hashing any of the larger payloads.
func (p Packet) verify(s Selection, m v5.FeedSnapshot, protected []netip.Prefix) bool {
	if len(p.Parts) != len(m.Parts) || !verifyManifest(s.DistributionKey, p.Manifest, p.Signature) {
		return false
	}
	for i, part := range m.Parts {
		if len(p.Parts[i]) != part.Size || fingerprint(p.Parts[i]) != part.SHA256 {
			return false
		}
	}
	return s.validFeedNetworks(m.Parts, p.Parts, maxFeedNetworks, protected)
}

// Grant comes from trusted local state. Resolve current role membership,
// step-up, enrollment, revocation and the committed checkpoint on each read.
// Return an error for disabled, ambiguous, restored or unavailable authority.
type Grant struct {
	Viewer    Actor
	Selection Selection
	Approval  Approval
	// Local consumer exclusions must come from the trusted resolver.
	// Keep them immutable during review and out of serialized records.
	Protected []netip.Prefix `json:"-"`
}

// View covers one authorized pair at one instant. The UI must discard it
// at Until and reauthorize on refresh. No identity or source is exported.
type View struct {
	PreviewSHA256                        string
	Revision, Generation                 uint64
	Skipped                              int
	At, Until                            time.Time
	IPv4, IPv6                           bool
	Fetched, Verified, Applied, Enforced string
	ProtectedOverlap                     string
	EntryLimits                          string
	AddressLimits                        string
}

func (g Grant) canRead() bool {
	if !approvalPin(g.Viewer.SubjectSHA256) {
		return false
	}
	switch g.Viewer.Role {
	case "read-only":
		return true
	case "admin", "supervisor", "approver":
		return g.Viewer.StepUp
	default:
		return false
	}
}

type window struct {
	grant     Grant
	at, until time.Time
}

func authorize(r *peerread.Reader, publisher, consumer peerread.Row, current func() (Grant, error)) (window, error) {
	if current == nil || r == nil {
		return window{}, ErrUnavailable
	}
	g, err := current()
	s := g.Selection
	pub, pok := publisher.Entry()
	sub, sok := consumer.Entry()
	if err != nil || !g.canRead() || !pok || !sok || pub.Identity != s.Publisher || sub.Identity != s.Consumer {
		return window{}, ErrUnavailable
	}
	// FeedWindow consults the peer authority and the clock. A resolver
	// may reuse its storage in either callback, even on the final read.
	borrowed := g.Protected
	if !g.checkProtected() {
		return window{}, ErrUnavailable
	}
	at, until, err := r.FeedWindow(publisher, consumer, s.Scope, s.PeerRevision, s.DistributionKey, s.ApprovalKey)
	if err != nil || !slices.Equal(borrowed, g.Protected) || at.Unix() < s.ValidFrom || at.Unix() >= s.ValidUntil {
		return window{}, ErrUnavailable
	}
	return window{grant: g, at: at, until: until}, nil
}

// Read checks both grants before and after bounded verification. A fresh
// membership selection does not imply fresh peer telemetry. Repeated reads
// of the same pending preview have no side effects.
func Read(r *peerread.Reader, publisher, consumer peerread.Row, current func() (Grant, error), p Packet) (View, error) {
	return read(r, publisher, consumer, current, nil, p)
}

func read(r *peerread.Reader, publisher, consumer peerread.Row, current func() (Grant, error), history []SignedManifest, p Packet) (View, error) {
	p, history, retained := p.freezeHeaders(history)
	if retained == nil {
		return View{}, ErrUnavailable
	}
	first, err := authorize(r, publisher, consumer, current)
	if err != nil || !retained() {
		return View{}, ErrUnavailable
	}
	s := first.grant.Selection
	m, err := v5.DecodeFeedSnapshot(p.Manifest)
	if err != nil || m.ObservedAt > first.at.Unix() || m.ExpiresAt <= first.at.Unix() {
		return View{}, ErrUnavailable
	}
	preview, err := previewDigest(s, m, p.Manifest, history)
	a := first.grant.Approval
	if err != nil || a.ApprovedAt < m.ObservedAt ||
		verifyApproval(a, preview, s.Revision, first.at, s.ApprovalKey) != nil || !p.verify(s, m, first.grant.Protected) {
		return View{}, ErrUnavailable
	}
	// Copy only the final, authenticated and validated payloads. Compare
	// bytes after the last callback without a second payload hashing pass.
	verified := make([][]byte, len(p.Parts))
	for i, data := range p.Parts {
		verified[i] = bytes.Clone(data)
	}
	last, err := authorize(r, publisher, consumer, current)
	if err != nil || !retained() || !slices.EqualFunc(verified, p.Parts, bytes.Equal) ||
		last.at.Before(first.at) || last.grant.Viewer != first.grant.Viewer || last.grant.Selection != s || !last.until.Equal(first.until) ||
		!sameApproval(a, last.grant.Approval) || verifyApproval(last.grant.Approval, preview, s.Revision, last.at, s.ApprovalKey) != nil {
		return View{}, ErrUnavailable
	}
	until := time.Unix(min(s.ValidUntil, m.ExpiresAt, a.Until), 0).UTC()
	if last.until.Before(until) {
		until = last.until
	}
	if !last.at.Before(until) {
		return View{}, ErrUnavailable
	}
	overlap := "not_checked"
	if s.ProtectedSHA256 != "" {
		overlap = "disjoint"
	}
	limits := "not_checked"
	if s.EntryLimits != (FeedEntryLimits{}) {
		limits = "within_limits"
	}
	addresses := "not_checked"
	if s.AddressLimits != (FeedAddressLimits{}) {
		addresses = "within_limits"
	}
	return View{PreviewSHA256: preview, Revision: s.Revision, Generation: m.Generation, Skipped: len(history), At: last.at, Until: until, IPv4: s.IPv4, IPv6: s.IPv6,
		Fetched: "unknown", Verified: "signature_and_bytes", Applied: "unknown", Enforced: "unknown", ProtectedOverlap: overlap, EntryLimits: limits, AddressLimits: addresses}, nil
}

func sameApproval(a, b Approval) bool {
	left, err := ApprovalDigest(a)
	right, other := ApprovalDigest(b)
	return err == nil && other == nil && left == right
}
