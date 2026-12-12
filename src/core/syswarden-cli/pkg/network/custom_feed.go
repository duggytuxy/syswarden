package network

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syswarden-cli/config"
	"syswarden-cli/pkg/system"
	"time"
)

type customFeedSource struct {
	url, pin, sidecar string
}

func (s ThreatIntelSelection) customSource(family int) customFeedSource {
	if family == 6 {
		return customFeedSource{s.CustomURLIPv6, s.CustomHashIPv6, s.CustomSHA256SidecarIPv6}
	}
	return customFeedSource{s.CustomURL, s.CustomHash, s.CustomSHA256Sidecar}
}

func (f customFeedSource) validate() error {
	if f == (customFeedSource{}) {
		return nil
	}
	if f.url == "" || (f.pin == "") == (f.sidecar == "") {
		return errors.New("provide an HTTPS URL and exactly one SHA-256 pin or sidecar")
	}
	if f.sidecar != "" {
		_, err := resolveSidecarURL(f.url, f.sidecar)
		return err
	}
	if _, err := validateHTTPSFeedURL(f.url); err != nil {
		return errors.New("invalid custom feed HTTPS URL")
	}
	return validateSHA256Digest(f.pin)
}

// A sidecar is evidence of agreement, never a pin or an independent quorum.
// Bind the two exact URLs in order without persisting paths or query strings.
func (f customFeedSource) authority() (origin, identity, quality string, err error) {
	origin, identity, err = sanitizedFeedSource(f.url)
	if err != nil {
		return "", "", "", errors.New("invalid custom feed origin")
	}
	if f.sidecar == "" {
		return origin, identity, feedEvidencePinnedDigest, nil
	}
	endpoint, err := resolveSidecarURL(f.url, f.sidecar)
	if err != nil {
		return "", "", "", err
	}
	binding := sha256.Sum256([]byte("syswarden.custom-sidecar.v1\x00" + f.url + "\x00" + endpoint))
	return origin, "sha256:" + hex.EncodeToString(binding[:]), feedEvidenceSidecar, nil
}

func (f customFeedSource) validateEvidence(e offlineQualificationFeedEvidence) error {
	origin, identity, quality, err := f.authority()
	if err != nil {
		return err
	}
	matches := e.status.SourceOrigin == origin && e.sourceIdentity == identity && e.status.EvidenceQuality == quality
	if f.sidecar != "" {
		if !matches || !approvedSHA256.MatchString(e.authoritySHA256) || strings.ToLower(e.authoritySHA256) != e.authoritySHA256 {
			return errors.New("custom feed does not match its configured source and SHA-256 sidecar")
		}
		return nil
	}
	pin, err := canonicalSHA256Digest(f.pin)
	if err != nil || !matches || pin != e.authoritySHA256 {
		return errors.New("custom feed does not match its configured source and pinned digest")
	}
	return nil
}

type customFeedCandidate struct {
	retrievedAt string
	selectedThreatIntelFeed
	standard      *mirrorConsensusGroup
	contributions [][]byte
	source        customFeedSource
	digest        string
	validation    cidrFeedPolicy
	feed          canonicalCIDRFeed
	metadata      feedProvenance
	visible       feedFileIdentity
	exists        bool
}

// Check all sidecars on both sides of the downloads. Any observed rotation
// rejects the entire selection, even if the first payload matched its digest.
func refreshCustomFeeds(ctx context.Context, client *http.Client, s ThreatIntelSelection, directory string) error {
	if err := s.validate(); err != nil {
		return err
	}
	if s.LANMode || s.ListChoice != config.ThreatListCustom {
		return errors.New("custom feed refresh is not selected")
	}
	var batch []customFeedCandidate
	for _, selected := range s.selectedFeeds() {
		source := s.customSource(selected.family)
		var digest string
		var err error
		if source.sidecar != "" {
			digest, err = fetchSidecarDigest(ctx, client, source.url, source.sidecar)
		} else if source.pin != "" {
			digest, err = canonicalSHA256Digest(source.pin)
		}
		if err != nil {
			return fmt.Errorf("IPv%d checksum: %w", selected.family, err)
		}
		selected.target.directory = directory
		batch = append(batch, customFeedCandidate{
			selectedThreatIntelFeed: selected, source: source, digest: digest,
			validation: cidrFeedPolicy{
				expectedFamily: selected.family, minimumEntries: 1,
				minimumIPv4PrefixBits: 24, minimumIPv6PrefixBits: 64,
				requirePublicAddresses: true,
			},
		})
	}
	for i := range batch {
		c := &batch[i]
		if s.IncludeStandard && c.family == 4 {
			standard, err := selectMirrorQuorum(ctx, client, system.ThreatIntelMirrors(config.ThreatListStandard), 2, standardValidation())
			if err != nil {
				return fmt.Errorf("required Standard IPv4: %w", err)
			}
			c.standard = standard
			if c.source.url == "" {
				continue
			}
		}
		feed, err := downloadCanonicalCIDRFeed(ctx, client, c.source.url, c.digest, c.validation)
		if err != nil {
			return fmt.Errorf("IPv%d feed: %w", c.family, publicCustomFeedError(err))
		}
		c.feed = feed
		c.retrievedAt = feedProvenanceNow().UTC().Format(time.RFC3339)
	}
	for i := range batch {
		c := &batch[i]
		if c.source.sidecar == "" {
			continue
		}
		again, err := fetchSidecarDigest(ctx, client, c.source.url, c.source.sidecar)
		if err != nil {
			return fmt.Errorf("IPv%d checksum recheck: %w", c.family, err)
		}
		if again != c.digest {
			return fmt.Errorf("IPv%d SHA-256 sidecar changed during refresh", c.family)
		}
	}
	return publishCustomFeeds(ctx, batch)
}

// A transport error or a malformed line may contain a private signed URL.
func publicCustomFeedError(err error) error {
	for _, reason := range []error{context.Canceled, context.DeadlineExceeded, errFeedRedirect, errFeedDigestMismatch} {
		if errors.Is(err, reason) {
			return reason
		}
	}
	return errors.New("download or address validation failed")
}

func (c *customFeedCandidate) prepareCustom(directory *os.Root) error {
	origin, identity, quality, err := c.source.authority()
	if err != nil {
		return err
	}
	policy := feedPublicationPolicy{
		verified: c.source.pin != "",
		sameAuthority: func(previous feedProvenance) bool {
			return previous.SourceURL == origin && previous.SourceIdentity == identity && previous.EvidenceQuality == quality
		},
		minimumRetentionPercent: 20, maximumGrowthPercent: 500, minimumUnverifiedOverlap: 50, plausibilityBaselineEntries: 10,
	}
	c.feed, c.visible, c.exists, err = prepareCanonicalFeedPublicationInDirectory(directory, c.target, c.feed, c.validation, policy)
	if err != nil {
		return err
	}
	c.metadata, err = newCurrentFeedProvenance(c.target, c.source.url, "", c.feed)
	if err != nil {
		return err
	}
	c.metadata.RetrievedAt = c.retrievedAt
	c.metadata.SourceIdentity = identity
	c.metadata.EvidenceQuality = quality
	c.metadata.AuthoritySHA256 = c.digest
	return validateFeedProvenance(c.metadata, c.target)
}

func publishCustomFeeds(ctx context.Context, batch []customFeedCandidate) error {
	if len(batch) != 1 && (len(batch) != 2 || batch[0].family != 4 || batch[1].family != 6) {
		return errors.New("invalid custom feed family selection")
	}
	first := &batch[0]
	directory, err := openFeedDirectory(first.target, filepath.Ext(first.target.name), true)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	lock, err := lockFeedPublication(directory, first.target)
	if err != nil {
		return err
	}
	defer unlockFeedDirectory(lock)
	for i := range batch {
		if err := batch[i].prepare(directory); err != nil {
			return fmt.Errorf("prepare IPv%d feed: %w", batch[i].family, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Check the entire selection before staging either family. An operator
	// can already have an IPv4 file when adding Standard to Custom IPv6.
	for _, c := range batch {
		if first.standard != nil && c.exists {
			if err := requireFeedWriterOrigin(directory, c.target, c.visible); err != nil {
				return err
			}
		}
		if len(batch) == 2 || first.standard != nil {
			if err := checkProvenanceDestination(directory, c.target); err != nil {
				return err
			}
		}
	}
	// The compatibility files are never firewall inputs. For a pair,
	// one pointer selects both immutable generations after staging.
	if len(batch) == 2 {
		first.metadata.PairedIPv6 = &batch[1].metadata
		if _, err := marshalFeedProvenance(first.metadata, first.target); err != nil {
			return err
		}
	}
	for i := range batch {
		c := &batch[i]
		if err := stageAttestedFeedInDirectory(directory, c.target, c.feed.content, c.metadata, c.visible, c.exists, c.contributions...); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := writeProvenanceCommitInDirectory(directory, first.target, first.metadata); err != nil {
		return err
	}
	if len(batch) == 1 {
		return nil
	}
	if err := feedPublicationHook("pair-durable"); err != nil {
		return err
	}
	return finishPairedFeedCommit(directory, first.target.directory)
}
