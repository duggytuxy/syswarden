//go:build linux

package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"
)

const (
	// Match the publisher's Standard per-source minimum before deduplication.
	minimumStandardIPv4Entries = 16
	combinedIPv4Evidence       = "standard-plus-custom"
	maximumIPv4LineBytes       = len("255.255.255.255/32\n")
)

// CombinedIPv4Status describes the two separately verified inputs to a single
// IPv4 snapshot. Only the union contributes to the global blocked count.
type CombinedIPv4Status struct {
	Standard FeedSourceStatus `json:"standard"`
	Custom   FeedSourceStatus `json:"custom"`
}

// FeedSourceStatus omits the private source identity, raw digest and URL path.
type FeedSourceStatus struct {
	SourceOrigins   []string `json:"source_origins"`
	RetrievedAt     string   `json:"retrieved_at"`
	Freshness       string   `json:"freshness"`
	AcceptedCount   int      `json:"accepted_count"`
	EvidenceQuality string   `json:"evidence_quality"`
}

type combinedIPv4Projection struct {
	standard, custom feedProvenanceProjection
	status           CombinedIPv4Status
}

func decodeCombinedIPv4Projection(parent feedProvenanceProjection, now time.Time) (*combinedIPv4Projection, error) {
	if parent.ByteSize > int64(maximumFeedEntries*maximumIPv4LineBytes) {
		return nil, errors.New("combined IPv4 exceeds its canonical size limit")
	}
	// The outer decoder has already rejected duplicate keys at every depth.
	var sources map[string]json.RawMessage
	if err := json.Unmarshal(parent.CombinedIPv4, &sources); err != nil || len(sources) != 2 || sources["standard"] == nil || sources["custom"] == nil {
		return nil, errors.New("combined IPv4 requires exactly Standard and Custom evidence")
	}
	var pair combinedIPv4Projection
	var earliest time.Time
	for _, source := range []struct {
		name   string
		record *feedProvenanceProjection
		status *FeedSourceStatus
	}{
		{"standard", &pair.standard, &pair.status.Standard},
		{"custom", &pair.custom, &pair.status.Custom},
	} {
		record, origins, retrieved, err := decodeFeedProjectionRecord(sources[source.name], threatFeedIPv4, now, true)
		if err != nil {
			return nil, fmt.Errorf("invalid %s IPv4 evidence: %w", source.name, err)
		}
		if record.State != "current" || retrieved.IsZero() || record.AcceptedCount > parent.AcceptedCount || record.ByteSize > parent.ByteSize {
			return nil, fmt.Errorf("invalid %s IPv4 source state or size", source.name)
		}
		if earliest.IsZero() || retrieved.Before(earliest) {
			earliest = retrieved
		}
		freshness, _ := record.freshness(retrieved, now)
		*source.record = record
		*source.status = FeedSourceStatus{
			SourceOrigins: origins, RetrievedAt: record.RetrievedAt, Freshness: freshness,
			AcceptedCount: record.AcceptedCount, EvidenceQuality: record.EvidenceQuality,
		}
	}
	if pair.standard.AcceptedCount < minimumStandardIPv4Entries {
		return nil, errors.New("combined IPv4 Standard contribution is too small")
	}
	if pair.standard.EvidenceQuality != "https-origin-quorum" || len(pair.status.Standard.SourceOrigins) < 2 ||
		parent.SourceURL != pair.standard.SourceURL || parent.SourceIdentity != pair.standard.SourceIdentity ||
		parent.RetrievedAt != earliest.Format(time.RFC3339) {
		return nil, errors.New("combined IPv4 provenance does not match the Standard quorum or source times")
	}
	if (pair.custom.EvidenceQuality != "operator-pinned-sha256" && pair.custom.EvidenceQuality != sidecarEvidence) || pair.custom.AuthoritySHA256 == "" {
		return nil, errors.New("combined IPv4 requires verified Custom evidence")
	}
	return &pair, nil
}

func (pair *combinedIPv4Projection) verify(directory *os.Root, union []byte) (*CombinedIPv4Status, error) {
	standard, standardID, err := readProjectionSnapshot(directory, pair.standard)
	if err != nil {
		return nil, fmt.Errorf("Standard IPv4 snapshot: %w", err)
	}
	custom, customID, err := readProjectionSnapshot(directory, pair.custom)
	if err != nil {
		return nil, fmt.Errorf("Custom IPv4 snapshot: %w", err)
	}
	if !matchesCombinedIPv4(union, standard, custom) {
		return nil, errors.New("combined IPv4 snapshot is not the canonical source union")
	}
	if err := reattestFeedProjectionFile(directory, pair.standard.snapshotName(), standardID); err != nil {
		return nil, fmt.Errorf("Standard IPv4 snapshot changed: %v", err)
	}
	if err := reattestFeedProjectionFile(directory, pair.custom.snapshotName(), customID); err != nil {
		return nil, fmt.Errorf("Custom IPv4 snapshot changed: %v", err)
	}
	status := pair.status
	return &status, nil
}

// Consume both sorted sources against the strictly increasing union. A shared
// prefix advances both inputs once. No additional address inventory is needed.
func matchesCombinedIPv4(union, standard, custom []byte) bool {
	var previous netip.Prefix
	for line := range bytes.Lines(union) {
		if len(line) > maximumIPv4LineBytes || line[len(line)-1] != '\n' {
			return false
		}
		text := string(line[:len(line)-1])
		prefix, err := netip.ParsePrefix(text)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.String() != text {
			return false
		}
		if previous.IsValid() {
			order := previous.Addr().Compare(prefix.Addr())
			if order > 0 || (order == 0 && previous.Bits() >= prefix.Bits()) {
				return false
			}
		}
		previous = prefix
		inStandard, inCustom := bytes.HasPrefix(standard, line), bytes.HasPrefix(custom, line)
		if !inStandard && !inCustom {
			return false
		}
		if inStandard {
			standard = standard[len(line):]
		}
		if inCustom {
			custom = custom[len(line):]
		}
	}
	return previous.IsValid() && len(standard) == 0 && len(custom) == 0
}
