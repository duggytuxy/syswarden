package v5

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
)

const (
	FeedSnapshotSchema   = "syswarden.feed-snapshot.v1"
	MaxFeedPartBytes     = 8 << 20
	MaxFeedSnapshotBytes = 4096
)

var ErrInvalidFeedSnapshot = errors.New("invalid feed snapshot manifest")

// FeedPart binds the exact bytes for one address family. When both families
// are present, ipv4 precedes ipv6.
type FeedPart struct {
	Family string `json:"family"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

// FeedSnapshot describes a single publication. Epoch is the feed epoch,
// separate from the opaque membership epoch in Publisher. Both feed counters
// use decimal strings on the wire to preserve their full precision.
// ObservedAt and ExpiresAt are UTC Unix seconds.
type FeedSnapshot struct {
	Publisher        NodeIdentity  `json:"publisher"`
	Scope            RateReference `json:"scope"`
	SourceSHA256     string        `json:"source_sha256"`
	ConfigSHA256     string        `json:"config_sha256"`
	ProvenanceSHA256 string        `json:"provenance_sha256"`
	KeySHA256        string        `json:"key_sha256"`
	PreviousSHA256   string        `json:"previous_sha256"`
	Epoch            uint64        `json:"epoch,string"`
	Generation       uint64        `json:"generation,string"`
	ObservedAt       int64         `json:"observed_at"`
	ExpiresAt        int64         `json:"expires_at"`
	Parts            []FeedPart    `json:"parts"`
}

type feedSnapshotDocument struct {
	Schema string `json:"schema"`
	FeedSnapshot
}

func feedDigest(s string) bool {
	return digest(s) && s != strings.Repeat("0", 64)
}

func (s FeedSnapshot) valid() bool {
	if s.Publisher.Validate() != nil || !identifier(s.Scope.Ref) || !feedDigest(s.Scope.SHA256) ||
		!feedDigest(s.SourceSHA256) || !feedDigest(s.ConfigSHA256) ||
		!feedDigest(s.ProvenanceSHA256) || !feedDigest(s.KeySHA256) {
		return false
	}
	if s.Epoch == 0 || s.Epoch == math.MaxUint64 || s.Generation == 0 || s.Generation == math.MaxUint64 {
		return false
	}
	if s.Generation == 1 {
		if s.PreviousSHA256 != "" {
			return false
		}
	} else if !feedDigest(s.PreviousSHA256) {
		return false
	}
	if s.ObservedAt <= 0 || s.ExpiresAt <= s.ObservedAt || s.ExpiresAt > 253402300799 ||
		s.ExpiresAt-s.ObservedAt > 86400 || len(s.Parts) < 1 || len(s.Parts) > 2 {
		return false
	}
	for i, part := range s.Parts {
		if !member("ipv4", "ipv6")(part.Family) || (i > 0 && s.Parts[i-1].Family >= part.Family) ||
			part.Size < 1 || part.Size > MaxFeedPartBytes || !feedDigest(part.SHA256) {
			return false
		}
	}
	return true
}

// EncodeFeedSnapshot emits compact struct-order JSON with no trailing newline.
// The manifest always includes previous_sha256, empty only for generation one.
func EncodeFeedSnapshot(s FeedSnapshot) ([]byte, error) {
	if !s.valid() {
		return nil, ErrInvalidFeedSnapshot
	}
	data, err := json.Marshal(feedSnapshotDocument{Schema: FeedSnapshotSchema, FeedSnapshot: s})
	if err != nil || len(data) > MaxFeedSnapshotBytes {
		return nil, ErrInvalidFeedSnapshot
	}
	return data, nil
}

// DecodeFeedSnapshot accepts only the exact canonical manifest bytes.
// Authentication, freshness, continuity and payload checks belong to the caller.
func DecodeFeedSnapshot(data []byte) (FeedSnapshot, error) {
	if len(data) > MaxFeedSnapshotBytes {
		return FeedSnapshot{}, ErrInvalidFeedSnapshot
	}
	if _, err := parseDocument(data); err != nil {
		return FeedSnapshot{}, ErrInvalidFeedSnapshot
	}
	var doc feedSnapshotDocument
	if json.Unmarshal(data, &doc) != nil || doc.Schema != FeedSnapshotSchema {
		return FeedSnapshot{}, ErrInvalidFeedSnapshot
	}
	canonical, err := EncodeFeedSnapshot(doc.FeedSnapshot)
	if err != nil || !bytes.Equal(canonical, data) {
		return FeedSnapshot{}, ErrInvalidFeedSnapshot
	}
	return doc.FeedSnapshot, nil
}
