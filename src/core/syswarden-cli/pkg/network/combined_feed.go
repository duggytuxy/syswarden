package network

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"syswarden-cli/config"
	"syswarden-cli/pkg/system"
)

const feedEvidenceCombined = "standard-plus-custom"

// The aggregate selects one effective snapshot. Each input points at the
// canonical bytes accepted under its own authority, even when both sets match.
type combinedFeedSources struct {
	Standard feedProvenance `json:"standard"`
	Custom   feedProvenance `json:"custom"`
}

func (c *customFeedCandidate) prepare(directory *os.Root) error {
	if c.standard == nil {
		return c.prepareCustom(directory)
	}
	mirrors := system.ThreatIntelMirrors(config.ThreatListStandard)
	policy := standardPublication()
	policy.verified = true
	policy.sameAuthority = func(previous feedProvenance) bool {
		return validateDataShieldSnapshotSource(previous, mirrors, dataShieldHistory) == nil
	}
	standard, visible, exists, err := prepareCanonicalFeedPublicationInDirectory(directory, c.target, c.standard.feed, standardValidation(), policy)
	if err != nil {
		return fmt.Errorf("Standard replacement: %w", err)
	}
	quorum, err := newCurrentFeedProvenanceFromSources(c.target, c.standard.sources(), "", standard)
	if err != nil {
		return err
	}
	quorum.EvidenceQuality = feedEvidenceOriginQuorum
	quorum.RetrievedAt = c.standard.retrievedAt
	if err := validateDataShieldSnapshotSource(quorum, mirrors, dataShieldConsumption); err != nil {
		return err
	}
	if c.source.url == "" {
		// A custom IPv6-only source adds no IPv4 authority.
		c.feed, c.visible, c.exists, c.metadata = standard, visible, exists, quorum
		return validateFeedProvenance(quorum, c.target)
	}
	if err := c.prepareCustom(directory); err != nil {
		return fmt.Errorf("Custom replacement: %w", err)
	}
	if exists != c.exists || (exists && !sameFeedFileState(visible, c.visible.info, c.visible.digest)) {
		return errors.New("IPv4 compatibility file changed during preparation")
	}
	sources := &combinedFeedSources{Standard: quorum, Custom: c.metadata}
	union, err := unionIPv4(standard, c.feed)
	if err != nil {
		return err
	}
	c.contributions = [][]byte{standard.content, c.feed.content}
	c.feed = union
	c.metadata = quorum
	c.metadata.CombinedIPv4 = sources
	c.metadata.EvidenceQuality = feedEvidenceCombined
	c.metadata.RetrievedAt = min(quorum.RetrievedAt, sources.Custom.RetrievedAt)
	c.metadata.ByteSize = int64(len(union.content))
	c.metadata.AcceptedCount = len(union.prefixes)
	digest := sha256.Sum256(union.content)
	c.metadata.SHA256 = hex.EncodeToString(digest[:])
	c.metadata.LastKnownGoodSHA256 = c.metadata.SHA256
	return validateFeedProvenance(c.metadata, c.target)
}

func unionIPv4(standard, custom canonicalCIDRFeed) (canonicalCIDRFeed, error) {
	// Rebuild from both current inputs. Subtracting the previous contribution
	// would lose addresses still owned by the other source.
	// Both inputs are already canonical and ordered. Stop at the effective
	// limit without building a map or sorting another full address inventory.
	left, right := standard.prefixes, custom.prefixes
	union := canonicalCIDRFeed{
		prefixes: make([]netip.Prefix, 0, min(len(left)+len(right), maximumCanonicalFeedEntries)),
		content:  make([]byte, 0, min(len(standard.content)+len(custom.content), maximumPublishedBytes)),
	}
	for len(left)+len(right) > 0 {
		if len(union.prefixes) >= maximumCanonicalFeedEntries {
			return canonicalCIDRFeed{}, errors.New("combined IPv4 feed exceeds publication entry limit")
		}
		var next netip.Prefix
		switch {
		case len(right) == 0 || len(left) > 0 && left[0].Compare(right[0]) < 0:
			next, left = left[0], left[1:]
		case len(left) == 0 || left[0] != right[0]:
			next, right = right[0], right[1:]
		default:
			next, left, right = left[0], left[1:], right[1:]
		}
		union.prefixes = append(union.prefixes, next)
		union.content = append(next.AppendTo(union.content), '\n')
		if len(union.content) > maximumPublishedBytes {
			return canonicalCIDRFeed{}, errors.New("combined IPv4 feed exceeds publication byte limit")
		}
	}
	return union, nil
}

func validateCombinedProvenance(parent feedProvenance, target feedFileTarget) error {
	pair := parent.CombinedIPv4
	if target.name != "syswarden_threatintel.ipv4" || pair == nil || parent.EvidenceQuality != feedEvidenceCombined || parent.AuthoritySHA256 != "" {
		return errors.New("invalid combined IPv4 provenance")
	}
	for _, part := range []feedProvenance{pair.Standard, pair.Custom} {
		if part.CombinedIPv4 != nil || part.PairedIPv6 != nil || part.State != feedStateCurrent ||
			part.AcceptedCount > parent.AcceptedCount || part.ByteSize > parent.ByteSize {
			return errors.New("invalid combined source state or bounds")
		}
		if err := validateFeedProvenance(part, target); err != nil {
			return fmt.Errorf("combined IPv4 source: %w", err)
		}
	}
	if parent.SourceURL != pair.Standard.SourceURL || parent.SourceIdentity != pair.Standard.SourceIdentity ||
		parent.RetrievedAt != min(pair.Standard.RetrievedAt, pair.Custom.RetrievedAt) ||
		pair.Standard.AcceptedCount < standardValidation().minimumEntries {
		return errors.New("combined IPv4 authority or time differs from its sources")
	}
	if err := validateDataShieldSnapshotSource(pair.Standard, system.ThreatIntelMirrors(config.ThreatListStandard), dataShieldHistory); err != nil {
		return err
	}
	if pair.Custom.AuthoritySHA256 == "" || (pair.Custom.EvidenceQuality != feedEvidencePinnedDigest && pair.Custom.EvidenceQuality != feedEvidenceSidecar) {
		return errors.New("combined IPv4 feed lacks verified Custom evidence")
	}
	return nil
}

func validateCombinedSelection(e offlineQualificationFeedEvidence, source customFeedSource) error {
	pair := e.combinedIPv4
	if e.status.EvidenceQuality != feedEvidenceCombined || pair == nil || e.authoritySHA256 != "" ||
		e.sourceIdentity != pair.Standard.SourceIdentity || e.status.SourceOrigin != pair.Standard.SourceURL {
		return errors.New("the selected Standard and Custom IPv4 sources have no matching combined commit")
	}
	if err := validateDataShieldSnapshotSource(pair.Standard, system.ThreatIntelMirrors(config.ThreatListStandard), dataShieldConsumption); err != nil {
		return err
	}
	custom, err := publicFeedProvenanceStatus(pair.Custom)
	if err != nil {
		return err
	}
	return source.validateEvidence(offlineQualificationFeedEvidence{status: custom, sourceIdentity: pair.Custom.SourceIdentity, authoritySHA256: pair.Custom.AuthoritySHA256})
}

func verifyCombinedContent(directory *os.Root, target feedFileTarget, metadata feedProvenance, content []byte) error {
	pair := metadata.CombinedIPv4
	var inputs [2][]byte
	for i, part := range []feedProvenance{pair.Standard, pair.Custom} {
		wire, err := readBoundFeedSnapshot(directory, target, part)
		if err != nil {
			return fmt.Errorf("read combined IPv4 contributor: %w", err)
		}
		if bytes.Count(wire, []byte{'\n'}) != part.AcceptedCount {
			return errors.New("incorrect IPv4 contributor count")
		}
		inputs[i] = wire
	}
	return verifyIPv4Union(content, inputs[0], inputs[1], metadata.AcceptedCount)
}

// Consume both sorted sources as we check the union. A shared prefix consumes
// one line from each input, with no second copy of the merged inventory.
func verifyIPv4Union(content, standard, custom []byte, count int) error {
	var previous netip.Prefix
	policy := standardValidation()
	for line := range bytes.Lines(content) {
		if count <= 0 || len(line) > len("255.255.255.255/32\n") || line[len(line)-1] != '\n' {
			return errors.New("invalid combined IPv4 line or count")
		}
		text := string(line[:len(line)-1])
		prefix, err := parseCanonicalFeedPrefix(text, policy)
		if err != nil || prefix.String() != text || (previous.IsValid() && previous.Compare(prefix) >= 0) {
			return errors.New("combined IPv4 snapshot is not canonical")
		}
		previous = prefix
		inStandard, inCustom := bytes.HasPrefix(standard, line), bytes.HasPrefix(custom, line)
		if !inStandard && !inCustom {
			return errors.New("unexpected combined IPv4 entry")
		}
		if inStandard {
			standard = standard[len(line):]
		}
		if inCustom {
			custom = custom[len(line):]
		}
		count--
	}
	if count != 0 || len(standard)+len(custom) != 0 {
		return errors.New("incomplete combined IPv4 snapshot")
	}
	return nil
}

func (m feedProvenance) snapshotDigests() []string {
	digests := []string{m.SHA256}
	if pair := m.CombinedIPv4; pair != nil {
		digests = append(digests, pair.Standard.SHA256, pair.Custom.SHA256)
	}
	return digests
}
