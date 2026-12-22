package feedreview

import (
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/peerread"
)

const MaxSkippedManifests = 32

// SignedManifest provides continuity across a missed publication. No
// intermediate addresses are requested, trusted or returned to the viewer.
type SignedManifest struct {
	Manifest, Signature []byte
}

// follow advances only a private copy. Expired publications are eligible
// as historical links within the same local authorization interval.
func (s Selection) follow(history []SignedManifest) (Selection, bool) {
	if s.PreviousGeneration == 0 || len(history) > MaxSkippedManifests {
		return Selection{}, false
	}
	for _, link := range history {
		m, err := v5.DecodeFeedSnapshot(link.Manifest)
		if err != nil || !s.matches(m) || !verifyManifest(s.DistributionKey, link.Manifest, link.Signature) {
			return Selection{}, false
		}
		s.PreviousGeneration = m.Generation
		s.PreviousSHA256 = fingerprint(link.Manifest)
		s.PreviousObservedAt = m.ObservedAt
	}
	return s, true
}

// CatchUpPreviewSHA256 checks the intervening signed manifests and binds
// the proposed target to the original consumer checkpoint. Require a new
// approval even if another consumer has already reviewed the same target.
func CatchUpPreviewSHA256(s Selection, history []SignedManifest, wire []byte) (string, error) {
	if len(history) == 0 || len(history) > MaxSkippedManifests {
		return "", ErrUnavailable
	}
	m, err := v5.DecodeFeedSnapshot(wire)
	if err != nil {
		return "", ErrUnavailable
	}
	return previewDigest(s, m, wire, history)
}

// ReadCatchUp checks an ordered history and one complete final packet.
// As with Read, callers must hold all supplied buffers immutable until
// return. This review never advances the consumer checkpoint.
func ReadCatchUp(r *peerread.Reader, publisher, consumer peerread.Row, current func() (Grant, error), history []SignedManifest, p Packet) (View, error) {
	if len(history) == 0 || len(history) > MaxSkippedManifests {
		return View{}, ErrUnavailable
	}
	return read(r, publisher, consumer, current, history, p)
}
