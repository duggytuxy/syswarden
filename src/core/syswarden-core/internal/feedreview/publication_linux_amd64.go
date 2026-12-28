package feedreview

import (
	"bytes"
	"context"
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

// PublicationSource is the publisher's independently enrolled catalog
// binding. Resolve the lease owner to this exact node and bind the selected
// representation, policy and constituents to the configuration in advance.
// Never derive these inputs from a submitted manifest.
type PublicationSource struct {
	Lease                          PublisherLease   `json:"-"`
	Publisher                      v5.NodeIdentity  `json:"-"`
	Scope                          v5.RateReference `json:"-"`
	Family                         string           `json:"-"`
	ConfigSHA256, ProvenanceSHA256 string           `json:"-"`
}

// AcquiredPart is a private in-process comparison record. It contains no
// addresses, validators or raw credentials and carries no execution authority.
type AcquiredPart struct {
	source    PublicationSource
	proof     VerifiedFeed
	size      int
	delivered int64
}

// AcquireForReview applies all canonical network acquisition checks. Only
// a changed response acknowledged by the ledger yields a comparison record.
// A cache hit or an uncertain final write cannot start a publication review.
func (p NetworkAcquisitionPolicy) AcquireForReview(ctx context.Context, ledger AcquisitionLedger, source PublicationSource,
	clock func() int64, fetch FetchOne) (string, AcquiredPart, error) {
	if source.Publisher.Validate() != nil || !source.Scope.WellFormed() || !approvalPin(source.Scope.SHA256) ||
		source.Family != p.Family || !approvalPin(source.ConfigSHA256) || !approvalPin(source.ProvenanceSHA256) {
		return "", AcquiredPart{}, ErrUnavailable
	}
	var part AcquiredPart
	outcome, err := p.acquire(ctx, ledger, source.Lease, clock, fetch, func(proof VerifiedFeed, size int, delivered int64) {
		part = AcquiredPart{source: source, proof: proof, size: size, delivered: delivered}
	})
	return outcome, part, err
}

// PublicationGrant requires the current independent mapping from lease
// owners to the publisher at both authority reads. Order sources by family
// and leave unused slots empty. Refuse a withdrawn or superseded lease.
type PublicationGrant struct {
	Grant   `json:"-"`
	Sources [2]PublicationSource `json:"-"`
}

func (a AcquiredPart) matches(m v5.FeedSnapshot, part v5.FeedPart) bool {
	s, lease := a.source, a.source.Lease
	return s.Publisher == m.Publisher && s.Scope == m.Scope && s.ConfigSHA256 == m.ConfigSHA256 &&
		s.ProvenanceSHA256 == m.ProvenanceSHA256 && lease.Source.SourceSHA256 == m.SourceSHA256 &&
		lease.Epoch == m.Epoch && s.Family == part.Family && a.proof.SHA256 == part.SHA256 && a.size == part.Size &&
		a.proof.valid(lease.Source, a.delivered) && a.proof.ObservedAt >= lease.ValidFrom && a.proof.ObservedAt == m.ObservedAt &&
		a.proof.ExpiresAt >= m.ExpiresAt && a.delivered < m.ExpiresAt && a.delivered < lease.ExpiresAt
}

// ReadAcquired compares one direct signed publication with one acknowledged
// change per family. Hold all borrowed inputs immutable under a single lease.
// The ordinary consumer verification still runs, including local exclusions
// and approval. The result describes historical acquisition only.
func ReadAcquired(r *peerread.Reader, publisher, consumer peerread.Row, current func() (PublicationGrant, error),
	packet Packet, parts ...AcquiredPart) (View, error) {
	return readAcquired(r, publisher, consumer, current, nil, packet, parts)
}

// ReadAcquiredCatchUp compares an acknowledged target with the signed
// path from one consumer's checkpoint. Historical links establish only
// continuity. Require a separate approval of this exact gap and target.
// Hold the payloads immutable as for ReadAcquired.
func ReadAcquiredCatchUp(r *peerread.Reader, publisher, consumer peerread.Row, current func() (PublicationGrant, error),
	history []SignedManifest, packet Packet, parts ...AcquiredPart) (View, error) {
	if len(history) == 0 || len(history) > MaxSkippedManifests {
		return View{}, ErrUnavailable
	}
	return readAcquired(r, publisher, consumer, current, history, packet, parts)
}

func sameSignedManifest(a, b SignedManifest) bool {
	return bytes.Equal(a.Manifest, b.Manifest) && bytes.Equal(a.Signature, b.Signature)
}

// Keep bounded copies of the signed headers for comparison across both
// authority lookups. A resolver may reuse its storage on the final read.
func (s SignedManifest) snapshot() (SignedManifest, bool) {
	if len(s.Manifest) == 0 || len(s.Manifest) > v5.MaxFeedSnapshotBytes ||
		len(s.Signature) == 0 || len(s.Signature) > maxManifestSignatureBytes {
		return SignedManifest{}, false
	}
	return SignedManifest{bytes.Clone(s.Manifest), bytes.Clone(s.Signature)}, true
}

func readAcquired(r *peerread.Reader, publisher, consumer peerread.Row, current func() (PublicationGrant, error),
	history []SignedManifest, packet Packet, parts []AcquiredPart) (View, error) {
	m, err := v5.DecodeFeedSnapshot(packet.Manifest)
	if err != nil || current == nil || len(parts) != len(m.Parts) {
		return View{}, ErrUnavailable
	}
	borrowed := SignedManifest{packet.Manifest, packet.Signature}
	target, ok := borrowed.snapshot()
	if !ok {
		return View{}, ErrUnavailable
	}
	packet.Manifest, packet.Signature = target.Manifest, target.Signature
	links := make([]SignedManifest, len(history))
	for i, link := range history {
		links[i], ok = link.snapshot()
		if !ok {
			return View{}, ErrUnavailable
		}
	}
	records := slices.Clone(parts)
	var sources [2]PublicationSource
	var delivered int64
	until := m.ExpiresAt
	for i, part := range records {
		if !part.matches(m, m.Parts[i]) {
			return View{}, ErrUnavailable
		}
		sources[i] = part.source
		delivered = max(delivered, part.delivered)
		until = min(until, part.source.Lease.ExpiresAt)
	}
	if len(parts) == 2 {
		a, b := sources[0].Lease, sources[1].Lease
		if a.PublisherSHA256 != b.PublisherSHA256 || a.Source.Scope != b.Source.Scope ||
			a.Source.RepresentationSHA256 == b.Source.RepresentationSHA256 {
			return View{}, ErrUnavailable
		}
	}
	view, err := read(r, publisher, consumer, func() (Grant, error) {
		g, err := current()
		if err != nil || g.Sources != sources || g.Approval.ApprovedAt < delivered {
			return Grant{}, ErrUnavailable
		}
		return g.Grant, nil
	}, links, packet)
	if err != nil || !sameSignedManifest(borrowed, target) || !slices.EqualFunc(history, links, sameSignedManifest) ||
		!slices.Equal(parts, records) || view.At.Unix() >= until {
		return View{}, ErrUnavailable
	}
	if limit := time.Unix(until, 0).UTC(); view.Until.After(limit) {
		view.Until = limit
	}
	view.Fetched = "acknowledged_change"
	return view, nil
}
